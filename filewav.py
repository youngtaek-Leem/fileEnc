#!/usr/bin/env python3
"""Encrypt files into 48 kHz, 16-bit stereo PCM WAV files and restore them."""

from __future__ import annotations

import argparse
import os
import secrets
import struct
import sys
import wave
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


SAMPLE_RATE = 48_000
CHANNELS = 2
SAMPLE_WIDTH = 2
MAGIC = b"FWAV1\0\0\0"
HEADER = struct.Struct(">8sQ12s")
TAG_SIZE = 16


def encrypt_file(source: Path, wav_path: Path, key_path: Path) -> None:
    if not source.is_file():
        raise ValueError(f"Input file does not exist: {source}")
    if wav_path.exists() or key_path.exists():
        raise FileExistsError("Output WAV or key file already exists; choose unused paths")

    key = AESGCM.generate_key(bit_length=128)
    nonce = secrets.token_bytes(12)
    plaintext = source.read_bytes()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, MAGIC)
    payload = HEADER.pack(MAGIC, len(ciphertext), nonce) + ciphertext
    frame_size = CHANNELS * SAMPLE_WIDTH
    payload += bytes((-len(payload)) % frame_size)

    wav_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(wav_path), "wb") as wav_file:
        wav_file.setnchannels(CHANNELS)
        wav_file.setsampwidth(SAMPLE_WIDTH)
        wav_file.setframerate(SAMPLE_RATE)
        wav_file.writeframes(payload)

    # Hex text is portable across macOS and Windows and easy to transfer safely.
    with key_path.open("x", encoding="ascii", newline="\n") as key_file:
        key_file.write(key.hex() + "\n")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        # Windows does not support POSIX permission bits in the same way.
        pass


def decrypt_file(wav_path: Path, key_path: Path, output_path: Path) -> None:
    if output_path.exists():
        raise FileExistsError(f"Output file already exists: {output_path}")
    key_text = key_path.read_text(encoding="ascii").strip()
    try:
        key = bytes.fromhex(key_text)
    except ValueError as exc:
        raise ValueError("Key file must contain a 32-character hexadecimal AES-128 key") from exc
    if len(key) != 16:
        raise ValueError("Key file must contain a 32-character hexadecimal AES-128 key")

    with wave.open(str(wav_path), "rb") as wav_file:
        if (wav_file.getnchannels(), wav_file.getsampwidth(), wav_file.getframerate()) != (
            CHANNELS,
            SAMPLE_WIDTH,
            SAMPLE_RATE,
        ):
            raise ValueError("WAV must be uncompressed 48 kHz, 16-bit, stereo PCM")
        payload = wav_file.readframes(wav_file.getnframes())

    if len(payload) < HEADER.size:
        raise ValueError("WAV data is too short to contain a filewav header")
    magic, ciphertext_size, nonce = HEADER.unpack_from(payload)
    if magic != MAGIC:
        raise ValueError("WAV does not contain a supported filewav payload")
    start = HEADER.size
    end = start + ciphertext_size
    if ciphertext_size < TAG_SIZE or end > len(payload):
        raise ValueError("WAV payload length is invalid or truncated")

    try:
        plaintext = AESGCM(key).decrypt(nonce, payload[start:end], MAGIC)
    except Exception as exc:
        raise ValueError("Decryption failed: wrong key or corrupted WAV data") from exc

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("xb") as output_file:
        output_file.write(plaintext)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Store an AES-128-GCM encrypted file in a 48 kHz stereo PCM WAV."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    encrypt_parser = commands.add_parser("encrypt", help="Encrypt a file and create a WAV and key")
    encrypt_parser.add_argument("input", type=Path, help="File to encrypt")
    encrypt_parser.add_argument("wav", type=Path, help="Output WAV path")
    encrypt_parser.add_argument("key", type=Path, help="Output key file path; keep it secret")

    decrypt_parser = commands.add_parser("decrypt", help="Restore a file from WAV and key")
    decrypt_parser.add_argument("wav", type=Path, help="Input WAV path")
    decrypt_parser.add_argument("key", type=Path, help="AES-128 key file")
    decrypt_parser.add_argument("output", type=Path, help="Restored file path")

    args = parser.parse_args()
    try:
        if args.command == "encrypt":
            encrypt_file(args.input, args.wav, args.key)
            print(f"Created WAV: {args.wav}")
            print(f"Created key: {args.key}")
        else:
            decrypt_file(args.wav, args.key, args.output)
            print(f"Restored file: {args.output}")
    except (OSError, ValueError, wave.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
