/**
 * web/lib/imap-test.ts
 * Real IMAP TLS connection tester and message retriever for Gmail Sentinel mailboxes.
 *
 * Invariants:
 * 1. Strict SSRF Protection: Rejects any host other than imap.gmail.com:993.
 * 2. TLS Certificate Verification: Mandatory TLS with rejectUnauthorized: true.
 * 3. Step validation: Greeting -> LOGIN -> SELECT INBOX -> (optional FETCH) -> LOGOUT.
 * 4. Zero Credential Exposure: Password is never logged, printed, or echoed in errors.
 * 5. CRLF Injection Prevention & Literal-Aware FETCH Parsing.
 */

import tls from "node:tls";

export interface ImapMessageHeader {
  uid: number;
  subject: string;
  sender: string;
  recipient?: string;
  date: string;
  messageId: string;
  rawEmail?: string;
}

export interface ImapTestOptions {
  fetchMessages?: boolean;
  includeBody?: boolean;
  maxMessages?: number;
  sinceUid?: number;
}

export interface ImapTestResult {
  success: boolean;
  message: string;
  error?: string;
  step?: "DNS_TLS" | "GREETING" | "LOGIN" | "SELECT_INBOX" | "FETCH_HEADERS" | "LOGOUT";
  messages?: ImapMessageHeader[];
  totalMessages?: number;
}

export function decodeMimeWord(str: string): string {
  if (!str) return "";
  return str.replace(/=\?([^?]+)\?([BQbq])\?([^?]*)\?=/g, (_, charset, encoding, text) => {
    try {
      if (encoding.toUpperCase() === "B") {
        return Buffer.from(text, "base64").toString(
          charset.toLowerCase() === "utf-8" ? "utf-8" : "latin1"
        );
      } else if (encoding.toUpperCase() === "Q") {
        return text
          .replace(/_/g, " ")
          .replace(/=([0-9A-Fa-f]{2})/g, (_m: string, hex: string) =>
            String.fromCharCode(parseInt(hex, 16))
          );
      }
    } catch {
      return text;
    }
    return text;
  });
}

export function parseHeaderBlock(rawHeaders: string): {
  subject: string;
  sender: string;
  recipient: string;
  date: string;
  messageId: string;
} {
  const lines = rawHeaders.split(/\r?\n/);
  const unfolded: string[] = [];
  for (const line of lines) {
    if (/^[ \t]/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += " " + line.trim();
    } else if (line.trim().length > 0) {
      unfolded.push(line);
    }
  }

  let subject = "No Subject";
  let sender = "Unknown Sender";
  let recipient = "";
  let date = "";
  let messageId = "";

  for (const line of unfolded) {
    const colonIdx = line.indexOf(":");
    if (colonIdx === -1) continue;
    const headerName = line.slice(0, colonIdx).trim().toLowerCase();
    const headerVal = decodeMimeWord(line.slice(colonIdx + 1).trim());

    if (headerName === "subject" && subject === "No Subject") subject = headerVal || "No Subject";
    else if (headerName === "from" && sender === "Unknown Sender") sender = headerVal || "Unknown Sender";
    else if (headerName === "to" && !recipient) recipient = headerVal;
    else if (headerName === "date" && !date) date = headerVal;
    else if (headerName === "message-id" && !messageId) messageId = headerVal;
  }

  return { subject, sender, recipient, date, messageId };
}

/**
 * Literal-aware IMAP untagged FETCH parser.
 * Accurately reads `{N}\r\n` byte slices so parentheses or `A003 OK` inside subjects/bodies cannot truncate payloads.
 */
export function parseImapFetchResponses(rawOutput: string): ImapMessageHeader[] {
  const messages: ImapMessageHeader[] = [];
  const fetchStartRegex = /\*\s+(\d+)\s+FETCH\s+\(/gi;
  let match: RegExpExecArray | null;

  while ((match = fetchStartRegex.exec(rawOutput)) !== null) {
    const seq = parseInt(match[1], 10);
    const startIdx = match.index + match[0].length;
    const windowSlice = rawOutput.slice(startIdx, Math.min(rawOutput.length, startIdx + 131072));

    const uidMatch = windowSlice.match(/\bUID\s+(\d+)\b/i);
    const uid = uidMatch ? parseInt(uidMatch[1], 10) : seq;

    const litMatch = windowSlice.match(/\{(\d+)\}\r?\n/);
    let payloadText = "";
    if (litMatch && litMatch.index !== undefined) {
      const byteLen = Math.min(parseInt(litMatch[1], 10), 131072);
      const litStart = startIdx + litMatch.index + litMatch[0].length;
      const buf = Buffer.from(rawOutput.slice(litStart, litStart + byteLen + 256), "utf8");
      payloadText = buf.subarray(0, byteLen).toString("utf8");
    } else {
      const endMatch = windowSlice.match(/\)\r?\n(?=\*\s+\d+\s+FETCH|\r?\n?A\d+\s+(?:OK|NO|BAD))/i);
      payloadText = endMatch && endMatch.index !== undefined ? windowSlice.slice(0, endMatch.index) : windowSlice.slice(0, 8192);
    }

    const headerEnd = payloadText.search(/\r?\n\r?\n/);
    const headerBlock = headerEnd !== -1 ? payloadText.slice(0, headerEnd) : payloadText;
    const parsed = parseHeaderBlock(headerBlock);

    messages.push({
      uid,
      subject: parsed.subject,
      sender: parsed.sender,
      recipient: parsed.recipient,
      date: parsed.date || new Date().toISOString(),
      messageId: parsed.messageId || `<uid-${uid}@gmail.local>`,
      rawEmail: payloadText,
    });
  }

  messages.sort((a, b) => b.uid - a.uid);
  return messages;
}

export async function testGmailImapConnection(
  email: string,
  appPassword: string,
  options?: ImapTestOptions
): Promise<ImapTestResult> {
  const host = "imap.gmail.com";
  const port = 993;
  const timeoutMs = 15000;

  // SSRF & CRLF Command Injection Guards
  const cleanEmail = (email || "").trim();
  const cleanPassword = (appPassword || "").trim();

  if (/[\r\n]/.test(cleanEmail) || /[\r\n]/.test(cleanPassword)) {
    return {
      success: false,
      message: "Invalid characters in credentials.",
      error: "INVALID_CREDENTIALS",
      step: "LOGIN",
    };
  }

  if (!cleanEmail || !cleanEmail.includes("@")) {
    return {
      success: false,
      message: "Invalid email address format.",
      error: "INVALID_EMAIL",
      step: "DNS_TLS",
    };
  }

  if (!cleanPassword) {
    return {
      success: false,
      message: "App Password cannot be empty.",
      error: "EMPTY_PASSWORD",
      step: "LOGIN",
    };
  }

  return new Promise<ImapTestResult>((resolve) => {
    let resolved = false;
    let socket: tls.TLSSocket | null = null;
    let currentStep: "GREETING" | "LOGIN" | "SELECT_INBOX" | "FETCH_HEADERS" | "LOGOUT" = "GREETING";
    let buffer = "";
    let fetchBuffer = "";
    let totalMessages = 0;
    let parsedMessages: ImapMessageHeader[] = [];

    const finish = (result: ImapTestResult) => {
      if (resolved) return;
      resolved = true;
      clearTimeout(timer);
      try {
        if (socket && !socket.destroyed) {
          socket.end();
          socket.destroy();
        }
      } catch {
        // ignore socket cleanup error
      }
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({
        success: false,
        message: `Connection to ${host}:${port} timed out after ${timeoutMs / 1000}s.`,
        error: "TIMEOUT",
        step: currentStep === "GREETING" ? "DNS_TLS" : currentStep,
      });
    }, timeoutMs);

    try {
      socket = tls.connect(
        {
          host,
          port,
          servername: host,
          minVersion: "TLSv1.2",
          rejectUnauthorized: true,
        },
        () => {}
      );

      socket.setEncoding("utf8");

      socket.on("data", (data: string) => {
        if (currentStep === "FETCH_HEADERS") {
          fetchBuffer += data;
          const taggedEnd = fetchBuffer.match(/(?:^|\r\n)A003 (OK|NO|BAD)\b/i);
          if (taggedEnd) {
            if (taggedEnd[1].toUpperCase() === "OK") {
              parsedMessages = parseImapFetchResponses(fetchBuffer);
              if (options?.sinceUid && options.sinceUid > 0) {
                const since = options.sinceUid;
                parsedMessages = parsedMessages.filter((msg) => msg.uid > since);
              }
              const maxToKeep = Math.min(options?.maxMessages || 50, 100);
              parsedMessages = parsedMessages.slice(0, maxToKeep);
            }
            currentStep = "LOGOUT";
            try {
              socket?.write("A004 LOGOUT\r\n");
            } catch {
              // ignore
            }
            finish({
              success: true,
              message: `Successfully connected to imap.gmail.com:993 and retrieved ${parsedMessages.length} message(s).`,
              step: "FETCH_HEADERS",
              messages: parsedMessages,
              totalMessages,
            });
            return;
          }
          return;
        }

        buffer += data;
        const lines = buffer.split("\r\n");
        buffer = lines.pop() || "";

        for (const line of lines) {
          const trimmed = line.trim();

          if (currentStep === "GREETING") {
            if (trimmed.startsWith("* OK")) {
              currentStep = "LOGIN";
              const safeEmail = cleanEmail.replace(/["\\]/g, "\\$&");
              const safePass = cleanPassword.replace(/["\\]/g, "\\$&");
              socket?.write(`A001 LOGIN "${safeEmail}" "${safePass}"\r\n`);
            } else if (trimmed.startsWith("* BYE") || trimmed.startsWith("* NO")) {
              finish({
                success: false,
                message: "Gmail IMAP rejected initial connection: " + trimmed,
                error: "CONNECTION_REJECTED",
                step: "GREETING",
              });
              return;
            }
          } else if (currentStep === "LOGIN") {
            if (trimmed.startsWith("A001 OK")) {
              currentStep = "SELECT_INBOX";
              socket?.write("A002 SELECT INBOX\r\n");
            } else if (trimmed.startsWith("A001 NO") || trimmed.startsWith("A001 BAD")) {
              finish({
                success: false,
                message: "Gmail authentication failed. Please check your Gmail address and 16-character Google App Password.",
                error: "AUTHENTICATION_FAILED",
                step: "LOGIN",
              });
              return;
            }
          } else if (currentStep === "SELECT_INBOX") {
            const existsMatch = trimmed.match(/^\*\s+(\d+)\s+EXISTS/i);
            if (existsMatch) {
              totalMessages = parseInt(existsMatch[1], 10);
            }

            if (trimmed.startsWith("A002 OK")) {
              if (options?.fetchMessages && totalMessages > 0) {
                currentStep = "FETCH_HEADERS";
                fetchBuffer = "";
                const fetchField =
                  options.includeBody !== false
                    ? "BODY.PEEK[]<0.32768>"
                    : "BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO DATE MESSAGE-ID)]";
                const maxToFetch = Math.min(options?.maxMessages || 50, 100);

                if (options.sinceUid && options.sinceUid > 0) {
                  socket?.write(`A003 UID FETCH ${options.sinceUid + 1}:* (UID RFC822.SIZE ${fetchField})\r\n`);
                } else {
                  const startSeq = Math.max(1, totalMessages - maxToFetch + 1);
                  socket?.write(`A003 FETCH ${startSeq}:${totalMessages} (UID RFC822.SIZE ${fetchField})\r\n`);
                }
                return;
              }

              currentStep = "LOGOUT";
              try {
                socket?.write("A003 LOGOUT\r\n");
              } catch {
                // ignore
              }
              finish({
                success: true,
                message: "Successfully connected to imap.gmail.com:993 and verified INBOX access.",
                step: "SELECT_INBOX",
                totalMessages,
                messages: [],
              });
              return;
            } else if (trimmed.startsWith("A002 NO") || trimmed.startsWith("A002 BAD")) {
              finish({
                success: false,
                message: "Authenticated successfully, but failed to select INBOX: " + trimmed,
                error: "INBOX_SELECTION_FAILED",
                step: "SELECT_INBOX",
              });
              return;
            }
          }
        }
      });

      socket.on("error", (err: Error) => {
        const cleanMsg = err.message ? err.message.replace(/[\r\n\t]/g, " ") : "TLS Socket Error";
        finish({
          success: false,
          message: `TLS IMAP connection failed: ${cleanMsg}`,
          error: "SOCKET_ERROR",
          step: currentStep === "GREETING" ? "DNS_TLS" : currentStep,
        });
      });

      socket.on("close", () => {
        if (!resolved) {
          finish({
            success: false,
            message: "Connection closed unexpectedly by Gmail IMAP server.",
            error: "CONNECTION_CLOSED",
            step: currentStep,
          });
        }
      });
    } catch (err: any) {
      finish({
        success: false,
        message: `Failed to initiate TLS connection: ${err?.message || "Unknown error"}`,
        error: "INITIATION_ERROR",
        step: "DNS_TLS",
      });
    }
  });
}
