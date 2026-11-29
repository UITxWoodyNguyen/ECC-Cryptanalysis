# JWT ES256 Lab: Rich CLI Demo

This folder provides a terminal version of the four notebooks in `../`:

1. `get_tokens.ipynb` → `attack` collects two lab JWTs and checks for a repeated ECDSA `r`.
2. `recover_key.ipynb` → `attack` recovers the disposable lab signing key and verifies it against the public key.
3. `forge_admin.ipynb` → `attack` signs an admin JWT and requests the vulnerable server's admin endpoint.
4. `test_retest.ipynb` → `retest` checks the patched server, confirms recovery fails, and confirms the old admin JWT is rejected.

The CLI is written in Python and uses [Rich](https://github.com/Textualize/rich) for its terminal panels and result tables. It uses the project's existing signer/recovery code. The private key is held in memory only; generated JWTs and evidence are stored under `artifacts/` on the client PC and are ignored by Git.

## Three-PC topology

Use three computers on the same isolated lab LAN. Each computer should have a copy of this project and Python 3.11 or newer.

| Computer | Role | Port |
| --- | --- | --- |
| PC 1 | Vulnerable ES256 server (`app.py`) | TCP 8001 |
| PC 2 | CLI client: collect, recover, forge, then retest | Outbound to 8001 and 8002 |
| PC 3 | Patched ES256 server (`patched_app.py`) | TCP 8002 |

Use private LAN addresses (for example, `192.168.1.21` and `192.168.1.23`). The CLI refuses public Internet targets. `--allow-lan` is required when a server listens on a LAN interface or `0.0.0.0`; only use it on a private lab network. Do not expose these intentionally vulnerable services to the Internet or an untrusted network.

## Install the CLI dependencies

Run on **all three PCs** from the project root. The CLI requirements include the project's `requirements.txt` and Rich.

### Windows Command Prompt

```cmd
cd /d C:\path\to\ECC-Cryptanalysis
chcp 65001
.venv\Scripts\activate.bat
python -m pip install -r system-demos\jwt-es256\CLI-demo\requirements.txt
cd system-demos\jwt-es256
```

If the virtual environment has not been created yet, follow [`../../../venv-config.md`](../../../venv-config.md) first.

### Ubuntu

```bash
cd /path/to/ECC-Cryptanalysis
source .venv/bin/activate
python -m pip install -r system-demos/jwt-es256/CLI-demo/requirements.txt
cd system-demos/jwt-es256
```

## Run the demo in order

### 1. PC 1: start the vulnerable server

Find PC 1's private LAN address with `ipconfig` on Windows or `hostname -I` on Ubuntu. Start the server in its terminal:

```text
python CLI-demo/cli.py serve vulnerable --host 0.0.0.0 --allow-lan --port 8001
```

On Windows CMD, use the same command with backslashes if preferred:

```cmd
python CLI-demo\cli.py serve vulnerable --host 0.0.0.0 --allow-lan --port 8001
```

The server reports its local address. Leave it running. The default lab seed makes the vulnerable demo reproducible; do not pass real keys.

### 2. PC 2: collect tokens, recover the lab key, forge a JWT, and access the vulnerable service

Replace the example address with PC 1's private IP:

```text
python CLI-demo/cli.py attack --url http://192.168.1.21:8001
```

The command obtains two JWTs with different users, verifies repeated `r`, recovers `d`, checks `d·G = Q`, signs a short-lived admin JWT, and calls `/admin/flag`. Success is shown as HTTP 200 and `ADMIN_ACCESS_GRANTED`.

PC 2 stores these local artifacts in `CLI-demo/artifacts/`:

- `collected_tokens.json` — the two demo tokens and public key metadata.
- `legacy_admin.jwt` — the short-lived forged token used in the retest.
- `attack_evidence.json` — the attack outcome, without the private key.

Keep PC 2 available for the patched retest. The CLI does not transmit artifacts to another computer; both servers are contacted over the LAN.

### 3. PC 3: start a fresh patched server

Find PC 3's private LAN address and start the patched service:

```text
python CLI-demo/cli.py serve patched --host 0.0.0.0 --allow-lan --port 8002
```

This starts the patched signer with a new random key. Its JWKS contains the new key and does not contain the vulnerable server's old `kid`, modeling the rotation/revocation state used in C6–C7. Leave it running.

### 4. PC 2: run the retest against PC 3

Replace the example address with PC 3's private IP:

```text
python CLI-demo/cli.py retest --url http://192.168.1.23:8002
```

Expected results:

- Two different messages signed by the patched RFC 6979 signer have different `r` values.
- Recovery from those two new signatures fails because there is no repeated `r` group.
- The old admin JWT is rejected with HTTP **401** because its `kid` is absent from the patched server's JWKS.
- A valid new JWT with `role=user` is denied admin access with HTTP **403**.

The CLI writes `retest_evidence.json` to PC 2's `artifacts/` directory. A nonzero exit or red error panel means an expected condition failed; read the response and confirm that each CLI target points to the correct PC and port.

### 5. Stop both servers

Press **Ctrl+C** in the PC 1 and PC 3 server terminals when the demonstration is complete. The forged JWT expires after five minutes. Remove PC 2's `CLI-demo/artifacts/` directory when the lab evidence is no longer needed.

## Firewall notes for an isolated lab LAN

Allow inbound TCP 8001 on PC 1 and TCP 8002 on PC 3 only from the lab subnet. Replace the example subnet with the actual CIDR used by the lab.

Windows CMD (run as Administrator):

```cmd
netsh advfirewall firewall add rule name="ECC JWT Lab 8001" dir=in action=allow protocol=TCP localport=8001 remoteip=LocalSubnet
```

Run on PC 3 with `localport=8002` and a different rule name. Remove rules afterward with:

```cmd
netsh advfirewall firewall delete rule name="ECC JWT Lab 8001"
```

Ubuntu with UFW:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8001 proto tcp
```

Use port `8002` on PC 3. Remove the temporary rule with `sudo ufw delete allow from 192.168.1.0/24 to any port 8001 proto tcp`.

## Two-PC option

PC 1 can host both server versions sequentially; PC 2 remains the client. First run `serve vulnerable` and `attack`. Stop the vulnerable server with Ctrl+C, start `serve patched` on port 8002, then run `retest` from PC 2. The three-PC setup above keeps both versions available at once and is easier to present side by side.

## Troubleshooting

- **Connection refused / timeout:** confirm the server is running, the URL uses the server PC's private IP, and the correct inbound port is allowed from the lab subnet.
- **CLI rejects the target:** use a loopback or private LAN address; public addresses are intentionally blocked.
- **`r` is not repeated on the vulnerable server:** check that PC 1 is running `app.py`, not `patched_app.py`, on port 8001.
- **Old token is accepted by the patched server:** confirm PC 3 is a fresh `patched_app.py` process and its JWKS does not list the old `kid`.
- **Artifacts are missing on retest:** run `attack` on the same PC 2 and from the same project copy before `retest`.
