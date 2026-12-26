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

**New link**, next to each file, makes an encrypted link that works for 30 minutes. Each file
has one working link: making another, here or with the `link` command below, cancels the
earlier one. Opening a link doesn't use it up. Presigned links that you make with an AWS SDK
follow the usual S3 rules instead: they show the bucket, file name and access key ID, last until
they expire, and work only where the S3 port can be reached.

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

## Use it from outside your home

[Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/)
gives the server a public `https://` address without changing the router. Install it once, with
`winget install Cloudflare.cloudflared`. Access ends when you stop the server.

**To try it**, no account needed:

```powershell
python locals3.py serve --public          # add --lan to keep the home network address too
```

It prints a random address that changes at every start; links to the old one then stop working.
Cloudflare offers these for testing only.

**With your own name**, you need a domain that is on Cloudflare (a free plan is enough). Set up the
tunnel once, in one of two ways.

*On Cloudflare's website:* create a tunnel, and copy the token (it starts with `eyJ`) from the install
command it shows; there is no need to run that command. Add a public hostname to the tunnel, such as
`qamar-s3.example.com`, with service type `HTTP` and URL `127.0.0.1:9002`. Then add this line to `.env`:

```
CLOUDFLARE_TUNNEL_TOKEN=eyJ...
```

*Or in a terminal,* with your domain in place of `example.com`, choosing it in the browser page that `login` opens:

```powershell
cloudflared tunnel login
cloudflared tunnel create qamar-s3
cloudflared tunnel route dns qamar-s3 qamar-s3.example.com
```

Then, every time:

```powershell
python locals3.py serve --public https://qamar-s3.example.com
```

Know this about Cloudflare:

- **It can see the traffic.** HTTPS ends on its servers, so files you open and the keys you type
  when you sign in pass through them readable.
- **Uploads through it are limited to 100 MB per file** on the free plan. At home there is no such
  limit, and downloads are not affected.

`serve --public tailscale` uses [Tailscale Funnel](https://tailscale.com/kb/1223/funnel) instead. It
needs no domain and can't read the traffic, but its address ends in `.ts.net` and its speed is limited.
Install Tailscale, sign in, and run `tailscale set --hostname=qamar-s3` first.

What is reachable from outside:

- **The web console**, behind the two keys. Anyone can find the address, because HTTPS
  certificates are listed publicly, so the keys are what protects you. Don't share them.
- **Encrypted links.** The bucket, file name and expiry are sealed with AES-256-GCM, so a link
  reveals nothing about the file and can't be altered. **Whoever has the link can still
  open the file** until it expires or you make a new one.
- **Not the S3 API.** SDKs and the AWS CLI work only at home.

## If something goes wrong

| Problem | What to do |
|---|---|
| `can't open file ... locals3.py` | You are in another folder. `cd` to the project folder first. |
| `boto3 or cryptography is not installed` | Do the one-time setup under Start. After an update, repeat its last line. |
| `can't listen on port 9000` | The server is probably already running in another terminal. Use that one or stop it. |
| `Port 80 is not available` | Another program uses it. Add `:9001` to the address instead. |
| The phone can't find `qamar-s3.local` | Choose **Try another** under the QR code to use the IP address. |
| The phone can't connect at all | Start with `--lan`, use the same Wi-Fi (not guest or mobile data), and allow local network access in any VPN on either device. On Windows, allow Python through the firewall. |
| `qamar-s3.local` is slow on this computer | Add the `hosts` line above, or open <http://127.0.0.1:9001/>. |
| "That QR code has expired or was already used" | Choose **Open on phone** again for a new code. |
| The login screen is back | 24 hours have passed, or you opened a different address from the one you signed in on. |
| `it is too big for the public address` | Cloudflare refuses uploads over 100 MB. Upload it at home. |
| A link has expired, was replaced, or is not valid | Make a new one. |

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
  plain HTTP, so use it on trusted networks only. `serve --public` opens the console and links
  to the internet over HTTPS.
- **Stored files are not encrypted on disk.** Links and public traffic are.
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
| `server.py` | configures and runs the servers |
| `s3_http.py`, `sigv4.py` | the S3 API and request signatures |
| `store.py` | the SQLite storage |
| `console.py`, `console.html` | the web console |
| `links.py` | encrypted links |
| `tunnel.py` | the public address, through Cloudflare or Tailscale |
| `lan.py`, `qr.py` | the local network name, and QR codes for phones |
| `vault.py` | locked backups |
| `tests/` | `.venv\Scripts\python -m pytest`; runs against the real server |
