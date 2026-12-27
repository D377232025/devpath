# Devpath

Devpath is a personal developer workspace for projects, ideas, code notes, and tasks. It uses only the Python standard library, SQLite, and a plain HTML/CSS/JavaScript interface.

## Run locally

1. Use Python 3.10 or newer.
2. Start the app: `.\python.exe app.py` (or `python app.py` when Python is on your PATH).
3. Open `http://127.0.0.1:5000` and create an account.

The SQLite database is created at `var/app-instance/workspace.db`. Passwords are stored as secure hashes, and each account can access only its own workspace data.

For a deployment, set a persistent, randomly generated `SECRET_KEY` environment variable and run the server behind a reverse proxy.
