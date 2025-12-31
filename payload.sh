#!/bin/bash
# Title: Flock Camera Detector (WiFi + BLE + GPS)
# Device: Hak5 Pineapple Pager
# For authorized testing / situational awareness only.

########## USER CONFIG ##########

# ---- WiFi ----
WIFI_IFACE="wlan1"
MON_IFACE="${WIFI_IFACE}mon"
WIFI_SCAN_SECONDS=45
SLEEP_BETWEEN_SCANS=15

# SSID patterns (case-insensitive)
WIFI_SSID_REGEX='(flock|Flock-|FS_|test_flck)'

# ---- Shared OUI list (WiFi + BLE) ----
# One prefix per line in /root/flock_ouis.txt, e.g.:
# 90:38:AB
# AA-BB-CC
OUI_FILE="/root/flock_ouis.txt"

# ---- BLE ----
BLE_ENABLED="true"
BLE_IFACE="hci0"
BLE_SCAN_SECONDS=30

# Extra BLE name heuristic
BLE_NAME_REGEX='(flock)'

# ---- GPS ----
GPS_ENABLED="true"
# Uses gpspipe talking to gpsd; adjust if needed.

# ---- Logging ----
LOOT_DIR="/root/loot/flock-detector"
PAYLOAD_NAME="FlockCameraDetector"
CSV_BASE="/tmp/flockscan"

#################################

TARGET_OUIS=()
GPS_LAT=""
GPS_LON=""

load_ouis() {
    TARGET_OUIS=()
    [ -f "$OUI_FILE" ] || return 0

    while IFS= read -r line; do
        line="${line%%#*}"
        line="$(echo "$line" | tr -d '[:space:]')"
        [ -z "$line" ] && continue

        line="$(echo "$line" | tr 'a-z' 'A-Z' | tr '-' ':')"
        echo "$line" | grep -qE '^[0-9A-F:]{6,17}$' || continue

        TARGET_OUIS+=("$line")
    done < "$OUI_FILE"
}

mac_matches_oui_list() {
    local mac="$(echo "$1" | tr 'a-z' 'A-Z')"
    local pref len
    for pref in "${TARGET_OUIS[@]}"; do
        [ -z "$pref" ] && continue
        len=${#pref}
        if [ "${mac:0:$len}" = "$pref" ]; then
            return 0
        fi
    done
    return 1
}

get_gps() {
    GPS_LAT=""
    GPS_LON=""

    [ "$GPS_ENABLED" = "true" ] || return 0
    command -v gpspipe >/dev/null 2>&1 || return 0

    # Grab up to 10 JSON lines, take the last TPV
    local tpv
    tpv="$(gpspipe -w -n 10 2>/dev/null | grep TPV | tail -n1)"
    [ -z "$tpv" ] && return 0

    GPS_LAT="$(echo "$tpv" | sed -n 's/.*"lat":\([^,}]*\).*/\1/p')"
    GPS_LON="$(echo "$tpv" | sed -n 's/.*"lon":\([^,}]*\).*/\1/p')"

    # Basic sanity
    if [ -z "$GPS_LAT" ] || [ -z "$GPS_LON" ]; then
        GPS_LAT=""
        GPS_LON=""
    fi
}

setup() {
    mkdir -p "$LOOT_DIR"
    load_ouis

    echo "[$(date)] $PAYLOAD_NAME starting, loot -> $LOOT_DIR" \
        >> "$LOOT_DIR/collector.log"

    LED SETUP 2>/dev/null || true
}

start_monitor() {
    airmon-ng check kill >/dev/null 2>&1 || true
    airmon-ng start "$WIFI_IFACE" >/dev/null 2>&1 || true
}

stop_monitor() {
    airmon-ng stop "$MON_IFACE" >/dev/null 2>&1 || true
}

wifi_scan_once() {
    local ts="$(date '+%Y-%m-%d %H:%M:%S')"

    rm -f "${CSV_BASE}"* 2>/dev/null

    timeout "$WIFI_SCAN_SECONDS" \
        airodump-ng --output-format csv -w "$CSV_BASE" "$MON_IFACE" \
        >/dev/null 2>&1

    local csv="${CSV_BASE}-01.csv"
    [ -f "$csv" ] || return 0

    # Get one GPS fix for this scan window
    get_gps
    local glat="$GPS_LAT"
    local glon="$GPS_LON"

    local tmp="/tmp/flock_wifi_all.$$"
    local hits="/tmp/flock_wifi_hits.$$"

    awk '
        BEGIN {FS=","}
        NR > 2 && $1 != "" && $14 != "" { print }
    ' "$csv" > "$tmp"

    while IFS= read -r line; do
        [ -z "$line" ] && continue

        local bssid essid method=""
        bssid="$(echo "$line" | cut -d',' -f1 | tr 'a-z' 'A-Z')"
        essid="$(echo "$line" | awk -F',' '{print $14}')"

        if echo "$essid" | grep -qiE "$WIFI_SSID_REGEX"; then
            method="wifi_ssid"
        fi

        if [ -z "$method" ] && [ "${#TARGET_OUIS[@]}" -gt 0 ]; then
            if mac_matches_oui_list "$bssid"; then
                method="wifi_oui"
            fi
        fi

        [ -z "$method" ] && continue

        printf "%s,%s,%s,%s,%s\n" "$ts" "$method" "$glat" "$glon" "$line" \
            >> "$hits"

        # Unified GPS points log (easy to map later)
        printf "%s,%s,%s,%s,%s,%s,%s\n" \
            "$ts" "wifi" "$method" "$bssid" "$glat" "$glon" "$essid" \
            >> "$LOOT_DIR/gps_points.csv"
    done < "$tmp"

    if [ -s "$hits" ]; then
        local log_file="$LOOT_DIR/wifi_hits_$(date '+%Y%m%d_%H%M%S').log"
        {
            echo "===================================================="
            echo "WiFi Flock-like signatures @ $ts"
            echo "Source: $csv"
            echo
            echo "timestamp,method,lat,lon,BSSID,First time seen,Last time seen,Channel,Speed,Privacy,Cipher,Authentication,Power,Beacons,IV,LanIP,IDlength,ESSID,Key"
            cat "$hits"
            echo
        } >> "$log_file"

        cat "$hits" >> "$LOOT_DIR/all_wifi_hits.csv"

        LED ATTACK 2>/dev/null || true
        echo "[$ts] WiFi Flock-like hit(s) logged to $log_file"
    else
        LED SPECIAL 2>/dev/null || true
    fi

    rm -f "$tmp" "$hits" 2>/dev/null
}

ble_supported() {
    [ "$BLE_ENABLED" != "true" ] && return 0
    command -v hciconfig >/dev/null 2>&1 || return 1
    command -v hcitool >/dev/null 2>&1 || return 1
    hciconfig "$BLE_IFACE" >/dev/null 2>&1 || return 1
    return 0
}

ble_scan_once() {
    ble_supported || return 0

    local ts="$(date '+%Y-%m-%d %H:%M:%S')"

    # One GPS fix for this BLE window
    get_gps
    local glat="$GPS_LAT"
    local glon="$GPS_LON"

    hciconfig "$BLE_IFACE" up >/dev/null 2>&1 || true

    local raw="/tmp/flock_ble_raw.$$"
    local hits="/tmp/flock_ble_hits.$$"

    timeout "$BLE_SCAN_SECONDS" \
        hcitool -i "$BLE_IFACE" lescan --duplicates \
        > "$raw" 2>&1 || true

    while IFS= read -r line; do
        echo "$line" | grep -qE '^[0-9A-Fa-f:]{17}[[:space:]]+' || continue

        local mac name method=""
        mac="$(echo "$line" | awk '{print $1}' | tr 'a-z' 'A-Z')"
        name="$(echo "$line" | cut -d' ' -f2-)"

        if [ "${#TARGET_OUIS[@]}" -gt 0 ] && mac_matches_oui_list "$mac"; then
            method="ble_oui"
        fi

        if [ -z "$method" ] && [ -n "$BLE_NAME_REGEX" ] && [ -n "$name" ]; then
            echo "$name" | grep -qiE "$BLE_NAME_REGEX" && method="ble_name"
        fi

        [ -z "$method" ] && continue

        printf "%s,%s,%s,%s,%s,%s\n" \
            "$ts" "$method" "$glat" "$glon" "$mac" "$name" \
            >> "$hits"

        printf "%s,%s,%s,%s,%s,%s,%s\n" \
            "$ts" "ble" "$method" "$mac" "$glat" "$glon" "$name" \
            >> "$LOOT_DIR/gps_points.csv"
    done < "$raw"

    if [ -s "$hits" ]; then
        local log_file="$LOOT_DIR/ble_hits_$(date '+%Y%m%d_%H%M%S').log"
        {
            echo "===================================================="
            echo "BLE Flock-like signatures @ $ts"
            echo "Interface: $BLE_IFACE"
            echo
            echo "timestamp,method,lat,lon,MAC,Name"
            cat "$hits"
            echo
        } >> "$log_file"

        cat "$hits" >> "$LOOT_DIR/all_ble_hits.csv"

        LED ATTACK 2>/dev/null || true
        echo "[$ts] BLE Flock-like hit(s) logged to $log_file"
    fi

    rm -f "$raw" "$hits" 2>/dev/null
}

run() {
    setup
    start_monitor
    LED ATTACK 2>/dev/null || true

    while true; do
        wifi_scan_once
        ble_scan_once
        sleep "$SLEEP_BETWEEN_SCANS"
    done
}

stop() {
    stop_monitor
    LED FINISH 2>/dev/null || true
    echo "[$(date)] $PAYLOAD_NAME stopped" >> "$LOOT_DIR/collector.log"
}

run