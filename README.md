# 📡 Flock Camera Detector  
*WiFi + BLE + GPS Passive Detection Script for Hak5 Pineapple Pager*

A modular scanning utility designed for the **Hak5 Pineapple Pager**, capable of identifying nearby devices that may resemble/operate like *Flock-style license plate reader cameras* or similar surveillance hardware using **WiFi signatures, BLE broadcasts, OUI matching, and optional GPS logging**, all with timestamped loot collection.

> ⚠️ **For authorized security research, red-teaming, and situational awareness only.**  
> You are responsible for complying with all laws in your region.

---

## ✨ Features

| Feature | Description |
|--------|-------------|
| **WiFi Detection** | Airodump-based scanning using SSID patterns + OUI prefixes |
| **BLE Detection** | `lescan` filtering by MAC OUI or name pattern |
| **Shared OUI List Support** | `/root/flock_ouis.txt` — any number of MAC prefixes accepted |
| **GPS Logging** | Auto GPS pull via `gpspipe` for geo-mapped detections |
| **Continuous Monitor Mode** | Cycles WiFi → BLE → sleep delay — loops forever |
| **Loot Logging** | Each hit is archived with timestamps + export-friendly CSV format |
| **LED Feedback** | Pager LED indicates scan/hit/idle activity |

---

## 📁 Output Storage Structure

Loot is automatically saved to:


You can later import `gps_points.csv` into mapping tools (Google Earth, QGIS, Python Folium, KML converters etc.).

---

## 🔧 Configuration

At the top of the script:

```bash
# WiFi Interface
WIFI_IFACE="wlan1"
MON_IFACE="${WIFI_IFACE}mon"
WIFI_SCAN_SECONDS=45
SLEEP_BETWEEN_SCANS=15

# SSID patterns to flag
WIFI_SSID_REGEX='(flock|Flock-|FS_|test_flck)'

# OUI file (prefixes one per line)
OUI_FILE="/root/flock_ouis.txt"

# BLE
BLE_ENABLED="true"
BLE_IFACE="hci0"
BLE_SCAN_SECONDS=30
BLE_NAME_REGEX='(flock)'

# GPS
GPS_ENABLED="true"

# Loot Directory
LOOT_DIR="/root/loot/flock-detector"

nano /root/flock_ouis.txt
