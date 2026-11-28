-- =====================================================================
-- PHASE J: EPHEMERAL / SCHEDULED WORKER POLLING & ALERT DISPATCH RPCS
-- Additive migration preserving strict least-privilege table denials
-- (`sentinel_worker_role` has 0 direct table privileges; access via
-- SECURITY DEFINER RPCs bound to session_user + active capability lease).
-- =====================================================================

-- ---------------------------------------------------------------------
-- RPC J1: rpc_list_active_workers
-- Returns active worker/mailbox pairs eligible for polling. Zero secrets.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.rpc_list_active_workers()
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_caller_role TEXT;
    v_items JSONB;
BEGIN
    v_caller_role := session_user;
    IF NOT pg_has_role(v_caller_role, 'sentinel_worker_role', 'MEMBER') THEN
        RAISE EXCEPTION 'Access denied: caller % is not a member of sentinel_worker_role', v_caller_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT COALESCE(
        jsonb_agg(
            jsonb_build_object(
                'worker_id', w.id,
                'mailbox_id', mb.id,
                'poll_interval_seconds', w.poll_interval_seconds
            )
            ORDER BY w.created_at ASC
        ),
        '[]'::jsonb
    )
    INTO v_items
    FROM public.sentinel_workers w
    INNER JOIN public.sentinel_mailboxes mb
        ON mb.worker_id = w.id
       AND mb.user_id = w.user_id
    WHERE w.desired_state = 'RUNNING'
      AND mb.is_active = true
      AND mb.credential_status = 'ACTIVE'
      AND length(trim(mb.encrypted_credentials)) > 0;

    RETURN jsonb_build_object(
        'success', true,
        'workers', v_items
    );
END;
$$;


-- ---------------------------------------------------------------------
-- RPC J2: rpc_get_leased_mailbox_checkpoint
-- Retrieves persisted checkpoint & live-case presence for an active lease.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.rpc_get_leased_mailbox_checkpoint(
    p_worker_id UUID,
    p_lease_token TEXT,
    p_folder_name TEXT DEFAULT 'INBOX'
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_caller_role TEXT;
    v_provided_hash TEXT;
    v_worker RECORD;
    v_mailbox RECORD;
    v_cp RECORD;
    v_cp_found BOOLEAN := false;
    v_cp_uid BIGINT := 0;
    v_cp_uid_validity BIGINT := 0;
    v_cp_msg_id TEXT := NULL;
    v_cp_scan_ts TIMESTAMPTZ := NULL;
    v_live_count INTEGER := 0;
BEGIN
    v_caller_role := session_user;
    IF NOT pg_has_role(v_caller_role, 'sentinel_worker_role', 'MEMBER') THEN
        RAISE EXCEPTION 'Access denied: caller % is not a member of sentinel_worker_role', v_caller_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF p_worker_id IS NULL OR p_lease_token IS NULL OR length(trim(p_lease_token)) = 0 THEN
        RAISE EXCEPTION 'p_worker_id and p_lease_token are required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    BEGIN
        v_provided_hash := encode(sha256(decode(p_lease_token, 'hex')), 'hex');
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'Invalid capability token encoding'
            USING ERRCODE = 'invalid_parameter_value';
    END;

    SELECT id, user_id, lease_owner, lease_expires_at, lease_token_hash, desired_state
    INTO v_worker
    FROM public.sentinel_workers
    WHERE id = p_worker_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Worker % not found', p_worker_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF v_worker.lease_owner IS DISTINCT FROM v_caller_role
       OR v_worker.lease_expires_at IS NULL
       OR v_worker.lease_expires_at <= now()
       OR v_worker.desired_state <> 'RUNNING'
       OR v_worker.lease_token_hash IS DISTINCT FROM v_provided_hash THEN
        RAISE EXCEPTION 'Unauthorized or expired worker lease for worker %', p_worker_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT id
    INTO v_mailbox
    FROM public.sentinel_mailboxes
    WHERE worker_id = p_worker_id
      AND user_id = v_worker.user_id
      AND is_active = true
    LIMIT 1;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'reason', 'mailbox_not_configured'
        );
    END IF;

    SELECT id, last_processed_uid, uid_validity, last_processed_msg_id, last_scan_timestamp
    INTO v_cp
    FROM public.sentinel_checkpoints
    WHERE user_id = v_worker.user_id
      AND mailbox_id = v_mailbox.id
      AND folder_name = COALESCE(NULLIF(trim(p_folder_name), ''), 'INBOX')
    LIMIT 1;

    IF FOUND THEN
        v_cp_found := true;
        v_cp_uid := COALESCE(v_cp.last_processed_uid, 0);
        v_cp_uid_validity := COALESCE(v_cp.uid_validity, 0);
        v_cp_msg_id := v_cp.last_processed_msg_id;
        v_cp_scan_ts := v_cp.last_scan_timestamp;
    END IF;

    SELECT COUNT(*)::INTEGER
    INTO v_live_count
    FROM public.cases
    WHERE user_id = v_worker.user_id
      AND (case_number LIKE 'LIVE-%' OR raw_json->>'source' = 'live_mail');

    RETURN jsonb_build_object(
        'success', true,
        'mailbox_id', v_mailbox.id,
        'has_checkpoint', v_cp_found OR v_live_count > 0,
        'last_processed_uid', v_cp_uid,
        'uid_validity', v_cp_uid_validity,
        'last_processed_msg_id', v_cp_msg_id,
        'last_scan_timestamp', v_cp_scan_ts,
        'existing_live_count', v_live_count
    );
END;
$$;


-- ---------------------------------------------------------------------
-- RPC J3: rpc_save_leased_live_case
-- Atomically persists one deduplicated live email case + indicators
-- under verified worker lease ownership.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.rpc_save_leased_live_case(
    p_worker_id UUID,
    p_lease_token TEXT,
    p_case JSONB,
    p_indicators JSONB DEFAULT '[]'::jsonb
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_caller_role TEXT;
    v_provided_hash TEXT;
    v_worker RECORD;
    v_case_id UUID;
    v_inserted BOOLEAN := false;
    v_case_number TEXT;
    v_severity TEXT;
    v_confidence INTEGER;
    v_ind JSONB;
    v_ind_type TEXT;
    v_ind_val TEXT;
    v_ind_src TEXT;
    v_ind_count INTEGER := 0;
BEGIN
    v_caller_role := session_user;
    IF NOT pg_has_role(v_caller_role, 'sentinel_worker_role', 'MEMBER') THEN
        RAISE EXCEPTION 'Access denied: caller % is not a member of sentinel_worker_role', v_caller_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF p_worker_id IS NULL OR p_lease_token IS NULL OR length(trim(p_lease_token)) = 0 OR p_case IS NULL THEN
        RAISE EXCEPTION 'p_worker_id, p_lease_token, and p_case are required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    BEGIN
        v_provided_hash := encode(sha256(decode(p_lease_token, 'hex')), 'hex');
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'Invalid capability token encoding'
            USING ERRCODE = 'invalid_parameter_value';
    END;

    SELECT id, user_id, lease_owner, lease_expires_at, lease_token_hash, desired_state
    INTO v_worker
    FROM public.sentinel_workers
    WHERE id = p_worker_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Worker % not found', p_worker_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF v_worker.lease_owner IS DISTINCT FROM v_caller_role
       OR v_worker.lease_expires_at IS NULL
       OR v_worker.lease_expires_at <= now()
       OR v_worker.desired_state <> 'RUNNING'
       OR v_worker.lease_token_hash IS DISTINCT FROM v_provided_hash THEN
        RAISE EXCEPTION 'Unauthorized or expired worker lease for worker %', p_worker_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_case_number := COALESCE(NULLIF(trim(p_case->>'case_number'), ''), 'LIVE-UNKNOWN');
    v_severity := UPPER(COALESCE(NULLIF(trim(p_case->>'case_severity'), ''), 'MEDIUM'));
    IF v_severity NOT IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') THEN
        v_severity := 'MEDIUM';
    END IF;

    v_confidence := GREATEST(0, LEAST(COALESCE((p_case->>'verdict_confidence')::INTEGER, 85), 100));

    INSERT INTO public.cases (
        user_id,
        case_number,
        sha256,
        threat_verdict,
        risk_score,
        verdict_confidence,
        status,
        assigned_investigator,
        analyst_notes,
        case_severity,
        subject,
        sender,
        content_type,
        raw_json
    )
    VALUES (
        v_worker.user_id,
        v_case_number,
        COALESCE(NULLIF(trim(p_case->>'sha256'), ''), 'UNKNOWN'),
        COALESCE(NULLIF(trim(p_case->>'threat_verdict'), ''), 'CLEAN'),
        COALESCE(NULLIF(trim(p_case->>'risk_score'), ''), '0'),
        v_confidence,
        'Open',
        COALESCE(NULLIF(trim(p_case->>'assigned_investigator'), ''), 'Live Mail Monitor'),
        COALESCE(p_case->>'analyst_notes', ''),
        v_severity,
        COALESCE(NULLIF(p_case->>'subject', ''), '(No Subject)'),
        COALESCE(NULLIF(p_case->>'sender', ''), 'Unknown'),
        COALESCE(NULLIF(p_case->>'content_type', ''), 'message/rfc822'),
        COALESCE(p_case->'raw_json', '{}'::jsonb)
    )
    ON CONFLICT (user_id, case_number) DO NOTHING
    RETURNING id INTO v_case_id;

    IF v_case_id IS NOT NULL THEN
        v_inserted := true;

        IF p_indicators IS NOT NULL AND jsonb_typeof(p_indicators) = 'array' THEN
            FOR v_ind IN SELECT * FROM jsonb_array_elements(p_indicators) LOOP
                EXIT WHEN v_ind_count >= 100;
                v_ind_type := v_ind->>'type';
                v_ind_val := left(trim(COALESCE(v_ind->>'value', '')), 500);
                v_ind_src := left(COALESCE(NULLIF(trim(v_ind->>'source'), ''), 'Body/Headers'), 120);

                IF v_ind_type IN ('IP', 'URL', 'Email', 'Domain', 'Hash', 'UPI', 'Bank_Account')
                   AND length(v_ind_val) > 0 THEN
                    INSERT INTO public.indicators (case_id, user_id, type, value, source)
                    VALUES (v_case_id, v_worker.user_id, v_ind_type, v_ind_val, v_ind_src);
                    v_ind_count := v_ind_count + 1;
                END IF;
            END LOOP;
        END IF;
    ELSE
        SELECT id INTO v_case_id
        FROM public.cases
        WHERE user_id = v_worker.user_id
          AND case_number = v_case_number
        LIMIT 1;
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'inserted', v_inserted,
        'case_id', v_case_id,
        'case_number', v_case_number,
        'indicators_inserted', v_ind_count
    );
END;
$$;


-- ---------------------------------------------------------------------
-- RPC J4: rpc_advance_leased_checkpoint
-- Updates checkpoint monotonically & refreshes worker heartbeat/errors.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.rpc_advance_leased_checkpoint(
    p_worker_id UUID,
    p_lease_token TEXT,
    p_mailbox_id UUID,
    p_last_processed_uid BIGINT,
    p_last_processed_msg_id TEXT DEFAULT NULL,
    p_last_scan_timestamp TIMESTAMPTZ DEFAULT now(),
    p_folder_name TEXT DEFAULT 'INBOX',
    p_uid_validity BIGINT DEFAULT 0,
    p_error_message TEXT DEFAULT NULL
) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_caller_role TEXT;
    v_provided_hash TEXT;
    v_worker RECORD;
    v_folder TEXT;
    v_safe_uid BIGINT;
BEGIN
    v_caller_role := session_user;
    IF NOT pg_has_role(v_caller_role, 'sentinel_worker_role', 'MEMBER') THEN
        RAISE EXCEPTION 'Access denied: caller % is not a member of sentinel_worker_role', v_caller_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF p_worker_id IS NULL OR p_lease_token IS NULL OR length(trim(p_lease_token)) = 0 OR p_mailbox_id IS NULL THEN
        RAISE EXCEPTION 'p_worker_id, p_lease_token, and p_mailbox_id are required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    BEGIN
        v_provided_hash := encode(sha256(decode(p_lease_token, 'hex')), 'hex');
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'Invalid capability token encoding'
            USING ERRCODE = 'invalid_parameter_value';
    END;

    SELECT id, user_id, lease_owner, lease_expires_at, lease_token_hash, desired_state
    INTO v_worker
    FROM public.sentinel_workers
    WHERE id = p_worker_id;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF v_worker.lease_owner IS DISTINCT FROM v_caller_role
       OR v_worker.lease_expires_at IS NULL
       OR v_worker.lease_expires_at <= now()
       OR v_worker.desired_state <> 'RUNNING'
       OR v_worker.lease_token_hash IS DISTINCT FROM v_provided_hash THEN
        RETURN false;
    END IF;

    PERFORM 1
    FROM public.sentinel_mailboxes
    WHERE id = p_mailbox_id
      AND worker_id = p_worker_id
      AND user_id = v_worker.user_id;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    v_folder := COALESCE(NULLIF(trim(p_folder_name), ''), 'INBOX');
    v_safe_uid := GREATEST(0, COALESCE(p_last_processed_uid, 0));

    INSERT INTO public.sentinel_checkpoints (
        user_id,
        worker_id,
        mailbox_id,
        folder_name,
        uid_validity,
        last_processed_uid,
        last_processed_msg_id,
        last_scan_timestamp
    )
    VALUES (
        v_worker.user_id,
        p_worker_id,
        p_mailbox_id,
        v_folder,
        GREATEST(0, COALESCE(p_uid_validity, 0)),
        v_safe_uid,
        p_last_processed_msg_id,
        COALESCE(p_last_scan_timestamp, now())
    )
    ON CONFLICT (user_id, mailbox_id, folder_name) DO UPDATE
    SET
        worker_id = p_worker_id,
        uid_validity = CASE
            WHEN EXCLUDED.uid_validity > 0 THEN EXCLUDED.uid_validity
            ELSE public.sentinel_checkpoints.uid_validity
        END,
        last_processed_uid = GREATEST(public.sentinel_checkpoints.last_processed_uid, EXCLUDED.last_processed_uid),
        last_processed_msg_id = COALESCE(EXCLUDED.last_processed_msg_id, public.sentinel_checkpoints.last_processed_msg_id),
        last_scan_timestamp = EXCLUDED.last_scan_timestamp;

    IF p_error_message IS NOT NULL AND length(trim(p_error_message)) > 0 THEN
        UPDATE public.sentinel_workers
        SET
            last_heartbeat = now(),
            last_error = left(p_error_message, 300),
            error_count = error_count + 1,
            updated_at = now()
        WHERE id = p_worker_id;
    ELSE
        UPDATE public.sentinel_workers
        SET
            last_heartbeat = now(),
            last_error = NULL,
            error_count = 0,
            updated_at = now()
        WHERE id = p_worker_id;
    END IF;

    RETURN true;
END;
$$;


-- ---------------------------------------------------------------------
-- RPC J5: rpc_fetch_leased_alert_targets
-- Fetches enabled encrypted alert targets for the leased worker tenant.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.rpc_fetch_leased_alert_targets(
    p_worker_id UUID,
    p_lease_token TEXT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_caller_role TEXT;
    v_provided_hash TEXT;
    v_worker RECORD;
    v_targets JSONB;
BEGIN
    v_caller_role := session_user;
    IF NOT pg_has_role(v_caller_role, 'sentinel_worker_role', 'MEMBER') THEN
        RAISE EXCEPTION 'Access denied: caller % is not a member of sentinel_worker_role', v_caller_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF p_worker_id IS NULL OR p_lease_token IS NULL OR length(trim(p_lease_token)) = 0 THEN
        RAISE EXCEPTION 'p_worker_id and p_lease_token are required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    BEGIN
        v_provided_hash := encode(sha256(decode(p_lease_token, 'hex')), 'hex');
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'Invalid capability token encoding'
            USING ERRCODE = 'invalid_parameter_value';
    END;

    SELECT id, user_id, lease_owner, lease_expires_at, lease_token_hash, desired_state
    INTO v_worker
    FROM public.sentinel_workers
    WHERE id = p_worker_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Worker % not found', p_worker_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF v_worker.lease_owner IS DISTINCT FROM v_caller_role
       OR v_worker.lease_expires_at IS NULL
       OR v_worker.lease_expires_at <= now()
       OR v_worker.desired_state <> 'RUNNING'
       OR v_worker.lease_token_hash IS DISTINCT FROM v_provided_hash THEN
        RAISE EXCEPTION 'Unauthorized or expired worker lease for worker %', p_worker_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT COALESCE(
        jsonb_agg(
            jsonb_build_object(
                'id', a.id,
                'channel', a.channel,
                'encrypted_dispatch_config', a.encrypted_dispatch_config,
                'high_risk_only', a.high_risk_only,
                'last_dispatch_at', a.last_dispatch_at
            )
        ),
        '[]'::jsonb
    )
    INTO v_targets
    FROM public.sentinel_alerts a
    WHERE a.user_id = v_worker.user_id
      AND a.worker_id = v_worker.id
      AND a.is_enabled = true;

    RETURN jsonb_build_object(
        'success', true,
        'user_id', v_worker.user_id,
        'alerts', v_targets
    );
END;
$$;


-- ---------------------------------------------------------------------
-- RPC J6: rpc_record_leased_alert_dispatch
-- Updates alert telemetry after real delivery by the worker.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.rpc_record_leased_alert_dispatch(
    p_worker_id UUID,
    p_lease_token TEXT,
    p_alert_id UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_caller_role TEXT;
    v_provided_hash TEXT;
    v_worker RECORD;
BEGIN
    v_caller_role := session_user;
    IF NOT pg_has_role(v_caller_role, 'sentinel_worker_role', 'MEMBER') THEN
        RAISE EXCEPTION 'Access denied: caller % is not a member of sentinel_worker_role', v_caller_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF p_worker_id IS NULL OR p_lease_token IS NULL OR length(trim(p_lease_token)) = 0 OR p_alert_id IS NULL THEN
        RETURN false;
    END IF;

    BEGIN
        v_provided_hash := encode(sha256(decode(p_lease_token, 'hex')), 'hex');
    EXCEPTION WHEN OTHERS THEN
        RETURN false;
    END;

    SELECT id, user_id, lease_owner, lease_expires_at, lease_token_hash, desired_state
    INTO v_worker
    FROM public.sentinel_workers
    WHERE id = p_worker_id;

    IF NOT FOUND
       OR v_worker.lease_owner IS DISTINCT FROM v_caller_role
       OR v_worker.lease_expires_at IS NULL
       OR v_worker.lease_expires_at <= now()
       OR v_worker.desired_state <> 'RUNNING'
       OR v_worker.lease_token_hash IS DISTINCT FROM v_provided_hash THEN
        RETURN false;
    END IF;

    UPDATE public.sentinel_alerts
    SET
        last_dispatch_at = now(),
        dispatch_count = dispatch_count + 1
    WHERE id = p_alert_id
      AND user_id = v_worker.user_id
      AND worker_id = v_worker.id;

    RETURN FOUND;
END;
$$;


-- ---------------------------------------------------------------------
-- LEAST-PRIVILEGE GRANTS: sentinel_worker_role ONLY
-- ---------------------------------------------------------------------
REVOKE EXECUTE ON FUNCTION public.rpc_list_active_workers() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.rpc_get_leased_mailbox_checkpoint(UUID, TEXT, TEXT) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.rpc_save_leased_live_case(UUID, TEXT, JSONB, JSONB) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.rpc_advance_leased_checkpoint(UUID, TEXT, UUID, BIGINT, TEXT, TIMESTAMPTZ, TEXT, BIGINT, TEXT) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.rpc_fetch_leased_alert_targets(UUID, TEXT) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.rpc_record_leased_alert_dispatch(UUID, TEXT, UUID) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.rpc_list_active_workers() TO sentinel_worker_role;
GRANT EXECUTE ON FUNCTION public.rpc_get_leased_mailbox_checkpoint(UUID, TEXT, TEXT) TO sentinel_worker_role;
GRANT EXECUTE ON FUNCTION public.rpc_save_leased_live_case(UUID, TEXT, JSONB, JSONB) TO sentinel_worker_role;
GRANT EXECUTE ON FUNCTION public.rpc_advance_leased_checkpoint(UUID, TEXT, UUID, BIGINT, TEXT, TIMESTAMPTZ, TEXT, BIGINT, TEXT) TO sentinel_worker_role;
GRANT EXECUTE ON FUNCTION public.rpc_fetch_leased_alert_targets(UUID, TEXT) TO sentinel_worker_role;
GRANT EXECUTE ON FUNCTION public.rpc_record_leased_alert_dispatch(UUID, TEXT, UUID) TO sentinel_worker_role;
