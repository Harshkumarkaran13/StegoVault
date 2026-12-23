# StegoVault

[Live demo](https://stegovault-harshkumarkaran13.onrender.com) · [Deploy your own copy](https://render.com/deploy?repo=https://github.com/Harshkumarkaran13/StegoVault)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Harshkumarkaran13/StegoVault)

StegoVault is an image-steganography utility that encrypts a text message or file, embeds the encrypted bytes into a cover image, and divides the recovery key into threshold shares.

## Quick start on Windows

Requirements: Windows 10/11 and Python 3.12 or newer. Node, Docker, GPU, API key, and network access are not needed at runtime.

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\install.ps1
.\scripts\start.ps1
```

Open `http://127.0.0.1:8765` in your browser. Press Ctrl+C in the PowerShell window to stop the server. API docs are at `http://127.0.0.1:8765/api/docs`.

To install manually:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8765
```

The lock file records the dependency versions used to build this project. `requirements.in` lists the direct packages.

## Free public demo

The repository includes [`render.yaml`](render.yaml) for a free Render web service. The deployment uses the public-demo mode: selected content is sent to the hosted app over HTTPS and encrypted by the service. Do not submit confidential content. The service has no accounts or user authorization, and the project has not had an independent security review.

The free service accepts images up to 1,048,576 pixels, serializes image processing, and limits processing requests to 12 per minute per client. Render's free web services sleep after 15 minutes without traffic; waking up can take about a minute. Their local filesystem is temporary and is cleared when the service restarts, redeploys, or sleeps. See [Render's free service limitations](https://render.com/docs/free).

The hosted demo is available at [stegovault-harshkumarkaran13.onrender.com](https://stegovault-harshkumarkaran13.onrender.com). It may take about a minute to wake after an idle period. To create another copy, use the Deploy to Render button above and connect the GitHub repository to Render if prompted.

## Protect a payload

1. Select a detailed PNG, JPEG, or WebP cover image. StegoVault returns a PNG so the embedded DCT values are not lost to JPEG recompression.
2. Enter a message or choose a file.
3. Choose a share count and a minimum recovery threshold. The default is 2-of-3.
4. Download the carrier image and each `.svshare` file.
5. Give each share to a different trusted holder. Keep enough shares to recover and keep the image separate.

To recover, select the carrier and at least the threshold number of matching share files. AES-GCM authentication is checked before the payload is returned.

## Design

```text
Text/file -> JSON envelope -> AES-256-GCM -> Arnold bit-grid permutation
          -> DCT-QIM carrier PNG
Random 256-bit key -> Shamir polynomial over GF(2^8) -> separate .svshare files
Carrier PNG + threshold shares -> key reconstruction -> AES-GCM verification -> payload
```

- **AES-256-GCM** encrypts the envelope and authenticates both its contents and the carrier frame header. Each vault uses a fresh random key and 96-bit nonce. The Python `cryptography` implementation is used for the standard AEAD primitive. [AES-GCM documentation](https://cryptography.io/en/latest/hazmat/primitives/aead/)
- **Shamir Secret Sharing** evaluates a random polynomial over GF(2^8). Any configured threshold of shares reconstructs the AES key. The app checks share-set identity, unique indices, and consistency when more shares than the threshold are supplied.
- **Arnold transform** permutes the square, padded payload bit grid. It is a reversible permutation, not encryption.
- **DCT-QIM** changes the quantization parity of the difference between two mid-frequency coefficients in each 8×8 luminance block. The image is returned as PNG. The encoder immediately extracts the written bits and refuses a carrier that fails that check.
- The UI reports image distortion as PSNR against the cover. PSNR measures image similarity; it does not prove that embedding is imperceptible or secure.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Service status |
| `POST` | `/api/capacity` | Inspect dimensions and estimated payload capacity |
| `POST` | `/api/encode` | Encrypt, split the key, and return a carrier plus separate share data |
| `POST` | `/api/recover` | Recover and authenticate a payload using an image and shares |
| `GET` | `/api/docs` | Local API reference |
| `GET` | `/api/openapi.json` | OpenAPI schema |

The app has no database and does not retain inputs or generated outputs between requests. Multipart uploads may be spooled briefly to the operating system's temporary directory and are closed after processing. User downloads remain the user's responsibility.

## Limits and security notes

- StegoVault is an educational prototype. It has no account system, multi-user authorization, or audit store. Its public demo mode includes request limits but is not a production security boundary.
- The local start script binds to loopback. The optional Render service is public and processes uploads sent to that hosted service; use only non-sensitive demo content there.
- The cover must be a static PNG, JPEG, or WebP, no side larger than 8192 pixels and no more than 12 million pixels locally. The Render demo limits images to about one million pixels. API upload limits are 20 MB for an image and 1 MB for a payload file. Real DCT capacity is much lower than the upload limit and depends on image dimensions and structure.
- DCT embedding in this implementation is designed for lossless PNG preservation. JPEG recompression, resizing, color conversion, and some image editors can destroy the payload. The Arnold transform does not add secrecy.
- A `.svshare` file reveals no direct key fragment without the configured threshold, but shares are sensitive. Anyone who obtains enough shares and the carrier can recover the payload. Never distribute the full set alongside the image.
- Do not use this prototype as a substitute for a reviewed encryption product, secure key management, or a threat-modelled deployment. There has been no independent cryptographic or steganographic audit.
- Error text, file names, and payload contents are not intentionally logged. In local mode the app sends no data to an external service.

## Development

```powershell
$env:PYTHONPATH = (Get-Location).Path
python -m unittest discover -s tests -v
```

The tests cover AES-GCM round trips, Shamir threshold reconstruction, DCT frame extraction, and the end-to-end vault workflow. They validate this prototype's code paths, not resistance to steganalysis or attacks.
