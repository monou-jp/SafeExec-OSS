# SafeExec

![Command screen](docs/asset/img/ss_dashboard.png)

**SafeExec** is a lightweight Python tool that lets people run **only the commands an administrator has allow-listed** from a web browser.
It is meant for cases like "I don't want to hand out SSH access, but someone needs to restart a service, check disk usage, or run a backup."

The user interface and most documentation are in Japanese. This page summarizes how to install and run it.

## Features

- **Allow-list only**: only commands listed in the config file can run; arbitrary input from the browser is never executed
- **Clear UI**: each command shows its description and the exact command line; commands run without a page reload, with an elapsed-time counter and a result history. Groups, search, confirmation dialogs, dark mode, and phone layouts are supported
- **Single file**: the whole app is `index.py`; dependencies are Bottle and Jinja2. CSS and JavaScript are built in, so it works on servers without internet access
- **Runs three ways**: built-in server, CGI (Apache, etc.), or WSGI (gunicorn, mod_wsgi)
- **Secure defaults**: PBKDF2 password hashes, signed session cookies (HttpOnly, SameSite=Strict), CSRF tokens, login rate limiting, CSP and other security headers
- **Execution details**: exit code, duration, timeout, output size limit, copy-to-clipboard
- **Environment page**: OS, disk, memory, and Python/PHP/Perl/Ruby/Node.js versions (can be disabled)
- **Audit log**: logins, executions, and rejected requests are written to a log file

## Quick start

Requires Python 3.8 or later.

```bash
git clone https://github.com/monou-jp/SafeExec-OSS.git
cd SafeExec-OSS
python3 -m pip install -r requirements.txt

cp config.example.json config.json
python3 index.py --hash-password   # paste the output into "PASSWORD_HASH" in config.json
# edit "ALLOWED_COMMANDS" in config.json
python3 index.py --check-config
python3 index.py
```

Open <http://127.0.0.1:8082/> and log in with the password you chose.

## Configuration

```json
{
    "PASSWORD_HASH": "pbkdf2_sha256$600000$....",
    "ALLOWED_COMMANDS": {
        "Disk usage": "df -h",
        "Restart nginx": {
            "command": ["sudo", "systemctl", "restart", "nginx"],
            "description": "Restarts the web server",
            "group": "Web server",
            "confirm": true,
            "timeout": 30
        }
    }
}
```

A command can be a string (run through the shell), an array (run directly, without a shell), or an object with `command`, `description`, `timeout`, `cwd`, `shell`, `group`, and `confirm` (show a confirmation dialog before running).
See [docs/configuration.md](docs/configuration.md) for every option. The key names in the tables there are the same in any language.

## Deployment

- **Production**: run it under systemd as an unprivileged user, bound to `127.0.0.1`, behind an HTTPS reverse proxy (`deploy/systemd`, `deploy/nginx`)
- **CGI**: place `index.py` in a CGI directory; it detects CGI automatically. Keep `config.json` outside the document root and point to it with `SetEnv SAFEEXEC_CONFIG` (`deploy/apache/.htaccess`)
- **WSGI**: `gunicorn --bind 127.0.0.1:8082 index:application`

See [docs/deployment.md](docs/deployment.md) for details.

## Security

Please read [SECURITY.md](SECURITY.md). Report vulnerabilities privately through GitHub's "Report a vulnerability" button, not through public issues.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Copyright (C) 2026 [monou.jp](https://monou.jp). Licensed under the [GNU AGPL v3.0](LICENSE).
For commercial licensing or customization, contact [monou.jp](https://monou.jp).
