"use client";

import React, { useEffect } from 'react';
import { MapContainer, TileLayer, CircleMarker, Popup, Tooltip, Polyline, useMap } from 'react-leaflet';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';

// Fix Leaflet default icon issue in Next.js
delete (L.Icon.Default.prototype as any)._getIconUrl;

export interface GeoIPMapMarker {
  lat: number;
  lon: number;
  label: string;       // e.g., "Originating IP"
  ip: string;          // e.g., "185.220.101.5"
  role: 'origin' | 'relay' | 'destination';
  details?: string;    // e.g., "Moscow, Russia — AS48282"
}

export interface GeoIPMapProps {
  markers: GeoIPMapMarker[];
  zoom?: number;       // default 4
  height?: string;     // default "400px"
  showFlightPath?: boolean; // connect markers with lines
}

// Keep map centered when querying new indicators (MapContainer ignores center updates after mount)
const MapViewportController = ({ markers, zoom }: { markers: GeoIPMapMarker[]; zoom: number }) => {
  const map = useMap();

  useEffect(() => {
    const raf = requestAnimationFrame(() => map.invalidateSize());
    const timer = setTimeout(() => map.invalidateSize(), 150);
    return () => {
      cancelAnimationFrame(raf);
      clearTimeout(timer);
    };
  }, [map]);

  useEffect(() => {
    if (markers.length === 1) {
      map.setView([markers[0].lat, markers[0].lon], zoom, { animate: false });
    } else if (markers.length > 1) {
      const bounds = L.latLngBounds(markers.map(m => [m.lat, m.lon]));
      map.fitBounds(bounds, { padding: [50, 50], maxZoom: 10 });
    }
  }, [map, markers, zoom]);

  return null;
};

export const GeoIPMap: React.FC<GeoIPMapProps> = ({
  markers,
  zoom = 4,
  height = "400px",
  showFlightPath = false
}) => {
  const validMarkers = (markers || []).filter(
    (m) => Number.isFinite(m.lat) && Number.isFinite(m.lon) && Math.abs(m.lat) <= 90 && Math.abs(m.lon) <= 180
  );

  if (validMarkers.length === 0) {
    return null;
  }

  // Calculate initial center: average of all valid marker coordinates
  const centerLat = validMarkers.reduce((sum, m) => sum + m.lat, 0) / validMarkers.length;
  const centerLon = validMarkers.reduce((sum, m) => sum + m.lon, 0) / validMarkers.length;
  const center: [number, number] = [centerLat, centerLon];

  // Polyline coordinates
  const flightPathCoords: [number, number][] = validMarkers.map(m => [m.lat, m.lon]);

  const getMarkerColor = (role: string) => {
    switch (role) {
      case 'origin': return '#059669';
      case 'relay': return '#2563eb';
      case 'destination': return '#dc2626';
      default: return '#059669';
    }
  };

  const getMarkerRadius = (role: string) => {
    switch (role) {
      case 'origin': return 10;
      case 'relay': return 7;
      case 'destination': return 8;
      default: return 7;
    }
  };

  const getMarkerOpacity = (role: string) => {
    switch (role) {
      case 'origin': return 0.9;
      case 'relay': return 0.85;
      case 'destination': return 0.9;
      default: return 0.85;
    }
  };

  return (
    <div
      className="w-full bg-slate-800 border border-slate-700/50 rounded-lg overflow-hidden"
      style={{ height }}
    >
      <MapContainer
        center={center}
        zoom={zoom}
        style={{ height: '100%', width: '100%', background: '#0a0e17' }}
        scrollWheelZoom={false}
      >
        <TileLayer
          url="https://tile.openstreetmap.org/{z}/{x}/{y}.png"
          attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
        />

        {showFlightPath && validMarkers.length > 1 && (
          <Polyline
            positions={flightPathCoords}
            pathOptions={{ color: '#0284c7', weight: 2.5, dashArray: '8 4' }}
          />
        )}

        {validMarkers.map((marker, index) => (
          <CircleMarker
            key={`${marker.ip}-${marker.lat}-${marker.lon}-${index}`}
            center={[marker.lat, marker.lon]}
            radius={getMarkerRadius(marker.role)}
            pathOptions={{
              color: '#ffffff',
              fillColor: getMarkerColor(marker.role),
              fillOpacity: getMarkerOpacity(marker.role),
              weight: 3
            }}
          >
            <Tooltip direction="top" offset={[0, -10]}>
              <span className="font-sans text-xs font-semibold">{marker.label}: {marker.ip}</span>
            </Tooltip>
            <Popup>
              <div className="text-slate-800 font-sans p-1">
                <div className="font-semibold text-sm mb-1">{marker.label}</div>
                <div className="text-xs mb-1"><span className="font-semibold">Indicator:</span> {marker.ip}</div>
                {marker.details && (
                  <div className="text-xs text-slate-600">{marker.details}</div>
                )}
              </div>
            </Popup>
          </CircleMarker>
        ))}

        <MapViewportController markers={validMarkers} zoom={zoom} />
      </MapContainer>
    </div>
  );
};
