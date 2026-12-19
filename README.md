# local-s3

An on-premises alternative to AWS S3. It runs on your own machine, keeps everything in
one SQLite file, and takes uploads from a browser, the command line, or S3 tools and SDKs.

## Start

Needs Python 3.12 or newer. Run every command here from the project folder. Set up once:

```powershell
cd C:\path\to\local-s3
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt     # Linux/macOS: .venv/bin/python
```

Then, whenever you want to use it:

```powershell
python locals3.py serve         # leave running; Ctrl+C stops it
```

You don't need to activate the virtual environment; `locals3.py` finds it. The first run
generates an access key and a secret key, and saves them in `.env`. See them, from a second terminal, with
`python locals3.py info`.

Nothing connects to AWS. The keys work only with this server, and the `AWS_` names are
there because S3 tools look for them.

## Upload

**Browser:** open <http://127.0.0.1:9001/>, sign in with the two keys from `info`, open
or create a bucket, and upload files or a folder (or drop them on the page). You stay
signed in for 24 hours, even if the server restarts.

**New link**, next to each file, makes a presigned link that works for 30 minutes. Each file
has one working link: making another, here or with the `link` command below, cancels the
earlier one. Opening a link doesn't use it up. Presigned links that you make with an AWS SDK
follow the usual S3 rules instead, and last until they expire.

**Command line:** the bucket is created if it doesn't exist.

```powershell
python locals3.py upload report.pdf C:\photos my-files/2026
python locals3.py link my-files/2026/report.pdf    # 30-minute link; --hours changes that
```

**Existing S3 code:** set the variables printed by `info`. Current AWS SDKs and the
AWS CLI read them:

```python
boto3.client("s3").upload_file("report.pdf", "my-files", "report.pdf")
```

If a client can't find the bucket's host name, turn on path-style addressing.

## Use it from your phone

```powershell
python locals3.py serve --lan
```

Open the web console on this computer, sign in, choose **Open on phone** and scan the code
with the phone's camera. It signs that phone in for 24 hours. Each code works once, within
2 minutes.

The address is <http://qamar-s3.local/>. The server announces that name on the network, so
the router needs no setup. iPhones and most phones with Android 12 or newer understand it.
If a phone doesn't, choose **Try another** under the code to use the IP address. Sign-ins
belong to one address, so keep using the one you scanned.

To use `http://qamar-s3/` **on this computer**, and to avoid slow `.local` lookups when a
VPN is on, run this once in PowerShell as administrator:

```powershell
Add-Content "$env:windir\System32\drivers\etc\hosts" "`r`n127.0.0.1 qamar-s3 qamar-s3.local"
```

**Sign out** ends the sign-in on that device only.

## If something goes wrong

| Problem | What to do |
|---|---|
| `can't open file ... locals3.py` | You are in another folder. `cd` to the project folder first. |
| `boto3 is not installed` | Do the one-time setup under Start. |
| `can't listen on port 9000` | The server is probably already running in another terminal. Use that one or stop it. |
| `Port 80 is not available` | Another program uses it. Add `:9001` to the address instead. |
| The phone can't find `qamar-s3.local` | Choose **Try another** under the QR code to use the IP address. |
| The phone can't connect at all | Start with `--lan`, use the same Wi-Fi (not guest or mobile data), and allow local network access in any VPN on either device. On Windows, allow Python through the firewall. |
| `qamar-s3.local` is slow on this computer | Add the `hosts` line above, or open <http://127.0.0.1:9001/>. |
| "That QR code has expired or was already used" | Choose **Open on phone** again for a new code. |
| The login screen is back | 24 hours have passed, or you opened a different address from the one you signed in on. |
| A link says `AccessDenied` | It expired or was replaced. Make a new one. |

## Where the data is

Your files are in `.data`, and your settings in `.env`. Git ignores both, so a fresh clone
starts empty with new keys. To keep a store somewhere else, set `LOCALS3_HOME` to a folder;
it then holds both.

- `s3.db`: the SQLite database with all buckets, objects, versions, locks and sign-ins.
- `.env`: the port and the two keys. `.env.example` shows the format. To replace the keys, edit
  it and restart the server; that also cancels every link.

While the server runs, SQLite also keeps `s3.db-wal` and `s3.db-shm` next to it. They hold
recent writes, so **stop the server before copying the database**, and if those files are
still there after a crash, copy them too.

Object data is split into 1 MiB rows in the `chunks` table, each with a checksum that is
checked on every read. Space freed by deletes is reused, and returned to the disk the next
time the server starts.

## Before you rely on it

- **It is one file on one disk.** If the disk dies, everything is lost, so keep a copy on
  another one.
- **Writes take turns**, because SQLite allows one at a time. That suits one person or a
  small team, not heavy parallel uploads.
- **It covers the common S3 calls:** buckets, objects, multipart uploads, copies, ranges,
  presigned links, versioning and Object Lock. Others, such as policies, tags, encryption,
  lifecycle rules and CORS, return `NotImplemented`.
- **Network access is off by default.** `serve --lan` opens it to other machines over
  plain HTTP, so use it on trusted networks only. For anything wider, put HTTPS in front.
- **There is one pair of keys, with full access.** `info` shows it. To share a file, use `link`.
- **`serve` is a foreground process.** Register it as a service if it must survive reboots.

## Locked backups (optional)

```powershell
python locals3.py backup C:\work --keep-days 30
python locals3.py restore latest C:\restored
```

Snapshots are deduplicated and locked with S3 Object Lock. Until the lock expires they
can't be deleted through the S3 API, even with the keys, **and neither can you delete
them**, so start with a short `--keep-days`. Someone with access to `s3.db` itself can
still destroy them. Snapshots are not encrypted.
Other commands: `snapshots`, `verify`, `prune`.

## Files

| File | Purpose |
|---|---|
| `locals3.py` | command line, uploads, links |
| `server.py` | configures and runs the two servers |
| `s3_http.py`, `sigv4.py` | the S3 API and request signatures |
| `store.py` | the SQLite storage |
| `console.py`, `console.html` | the web console |
| `lan.py`, `qr.py` | the local network name, and QR codes for phones |
| `vault.py` | locked backups |
| `tests/` | `.venv\Scripts\python -m pytest`; runs against the real server |
