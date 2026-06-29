"""
decrypt_image_compare.py
---------------------------
Downloads the AES-encrypted photo from the ESP32-CAM's /capture endpoint,
decrypts it, and prints/logs performance metrics. Supports AES-128,
AES-192, and AES-256 — pick the matching key for whichever variant
is currently flashed onto the ESP32-CAM (see AES_MODE below).

Requirements:
    pip install pycryptodome requests
"""

import time
import csv
import os
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# ============================================================
#   *** SET THIS TO MATCH WHATEVER IS CURRENTLY FLASHED ***
# ============================================================
AES_MODE = 256   # change to 192 or 256 to match the .ino currently on the board

ESP32CAM_IP = "10.176.28.197"   # <-- change to the IP printed in Serial Monitor

# Keys MUST be byte-for-byte identical to the .ino file's AES_KEY for the
# matching AES_MODE. Lengths: 128->16 chars, 192->24 chars, 256->32 chars.
AES_KEYS = {
    128: b"CamSecretKey567!",                 # 16 bytes
    192: b"CamSecretKey192BitLongK!",         # 24 bytes
    256: b"CamSecretKey256BitLongerKeyHereX", # 32 bytes
}

CSV_LOG_FILE = "aes_comparsion.csv"


def get_aes_key():
    key = AES_KEYS[AES_MODE]
    expected_len = AES_MODE // 8
    if len(key) != expected_len:
        raise ValueError(
            f"AES_MODE={AES_MODE} needs a {expected_len}-byte key, "
            f"but AES_KEYS[{AES_MODE}] is {len(key)} bytes. Check the string length."
        )
    return key


def fetch_encrypted_image(ip: str):
    url = f"http://{ip}/capture"
    print(f"Requesting photo from {url} ...")

    t0 = time.time()
    resp = requests.get(url, timeout=15)
    network_time = time.time() - t0

    resp.raise_for_status()
    print(f"Received {len(resp.content)} encrypted bytes over the network in {network_time:.3f} s")

    esp_metrics = {
        "aes_bits": resp.headers.get("X-AES-Bits"),
        "capture_ms": resp.headers.get("X-Capture-Ms"),
        "encrypt_ms": resp.headers.get("X-Encrypt-Ms"),
        "original_bytes": resp.headers.get("X-Original-Bytes"),
        "heap_free": resp.headers.get("X-Heap-Free"),
    }
    return resp.content, network_time, esp_metrics


def decrypt_image(encrypted_data: bytes, key: bytes) -> bytes:
    iv = encrypted_data[:16]            # IV is always 16 bytes, regardless of AES_MODE
    ciphertext = encrypted_data[16:]

    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_padded = cipher.decrypt(ciphertext)
    decrypted = unpad(decrypted_padded, AES.block_size)
    return decrypted


def log_to_csv(row: dict):
    file_exists = os.path.isfile(CSV_LOG_FILE)
    with open(CSV_LOG_FILE, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=row.keys())
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)


def main():
    key = get_aes_key()

    try:
        encrypted_bytes, network_time, esp_metrics = fetch_encrypted_image(ESP32CAM_IP)
    except requests.exceptions.RequestException as e:
        print("Could not reach ESP32-CAM:", e)
        return

    # Sanity check: confirm the board is actually running the AES_MODE we expect
    reported_bits = esp_metrics.get("aes_bits")
    if reported_bits and int(reported_bits) != AES_MODE:
        print(f"WARNING: Python AES_MODE={AES_MODE} but ESP32 reports AES-{reported_bits}. "
              f"Set AES_MODE = {reported_bits} to match the currently flashed sketch.")
        return

    t0 = time.time()
    try:
        jpeg_bytes = decrypt_image(encrypted_bytes, key)
    except (ValueError, KeyError) as e:
        print("Decryption/padding error — check that the key matches the .ino file exactly:", e)
        return
    decrypt_time = time.time() - t0

    s = input("enter the file name:\t").strip() or "decrypted_photo"
    output_filename = f"{s}_aes{AES_MODE}.jpg"

    with open(output_filename, "wb") as f:
        f.write(jpeg_bytes)

    overhead_bytes = len(encrypted_bytes) - len(jpeg_bytes)
    decrypt_throughput = (len(jpeg_bytes) / 1024) / decrypt_time if decrypt_time > 0 else float("inf")

    print("\n---- PERFORMANCE METRICS ----")
    print(f"AES variant          : AES-{AES_MODE}")
    if esp_metrics["capture_ms"] is not None:
        print(f"ESP32 capture time   : {esp_metrics['capture_ms']} ms")
        print(f"ESP32 encryption time: {esp_metrics['encrypt_ms']} ms")
        print(f"ESP32 free heap after: {esp_metrics['heap_free']} bytes")
    else:
        print("ESP32-side metrics not found in response headers (older sketch version?)")

    print(f"Network transfer time: {network_time*1000:.2f} ms")
    print(f"PC decryption time   : {decrypt_time*1000:.2f} ms")
    print(f"Encrypted size       : {len(encrypted_bytes)} bytes")
    print(f"Decrypted (JPEG) size: {len(jpeg_bytes)} bytes")
    print(f"Overhead (IV+padding): {overhead_bytes} bytes")
    print(f"PC decrypt throughput: {decrypt_throughput:.2f} KB/s")
    print("------------------------------\n")

    print(f"Decrypted photo saved as: {output_filename}")

    # Log this run to CSV so you can build comparison graphs/tables for the paper
    log_to_csv({
        "aes_bits": AES_MODE,
        "esp32_capture_ms": esp_metrics.get("capture_ms"),
        "esp32_encrypt_ms": esp_metrics.get("encrypt_ms"),
        "esp32_heap_free": esp_metrics.get("heap_free"),
        "network_ms": round(network_time * 1000, 2),
        "pc_decrypt_ms": round(decrypt_time * 1000, 2),
        "encrypted_bytes": len(encrypted_bytes),
        "original_bytes": len(jpeg_bytes),
        "overhead_bytes": overhead_bytes,
        "decrypt_throughput_kbps": round(decrypt_throughput, 2),
    })
    print(f"Run logged to {CSV_LOG_FILE} — repeat for AES-192 and AES-256 to build your comparison table.")


if __name__ == "__main__":
    main()
