# File to WAV encryption utility

This command-line tool encrypts any file with AES-128-GCM and stores the
ciphertext in the PCM sample bytes of a WAV file. It supports macOS and Windows
with Python 3.10 or newer.

The generated WAV format is fixed at **48 kHz, 16-bit, 2-channel PCM**. It is a
data container and is not intended to be played as audio. Do not process it
with audio editors, codecs, resamplers, or lossy transfer services: changing
sample bytes will make authenticated decryption fail.

## Install

### macOS

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Encrypt

```sh
python filewav.py encrypt input.bin encrypted.wav test.key
```

The tool generates a random AES-128 key and nonce. The key is saved as 32
hexadecimal characters in `test.key`; protect and retain this file separately
from the WAV. The tool will not overwrite existing output files.

## Decrypt

```sh
python filewav.py decrypt encrypted.wav test.key restored.bin
```

The program checks the WAV format and AES-GCM authentication tag before writing
the restored file. A wrong key or modified WAV data causes decryption to fail.

## Format notes

The WAV data chunk contains a small filewav header, a random 12-byte nonce, and
AES-GCM ciphertext (including its 16-byte authentication tag), followed by
padding to a complete stereo sample frame. Original filename metadata is not
stored; choose the desired restored filename in the decrypt command.

This is a first-stage file container for software evaluation. It does not
implement A²B transmission or ECU integration.
