# illinois-global-review

This is the repository for the [Illinois Global Review website](http://globalreview.web.illinois.edu/), an international
news club at the University of Illinois Urbana-Champaign. The web app has a custom content management system, support for admin users, and workflows for creating and editing articles. The backend is written in Python and uses the Flask library with HTTP templates.

## Installation and Setup

You need Python 3.10 or newer and [PostgreSQL](https://www.postgresql.org/download/). After cloning this repo, run these
commands in the `app` directory:

```
pip install -r requirements.txt
createdb illinois_global_review
echo "DATABASE_URL=postgresql:///illinois_global_review" >> .env
flask db upgrade
python import_files.py
python run_app.py
```

- `.env` holds settings that are different on every computer. Each one needs to be on its own line.
- If the database has a username and password, `DATABASE_URL` looks like
  `postgresql://username:password@localhost/database_name`. Use a password with only letters and numbers, since symbols
  would have to be escaped.
- `flask db upgrade` creates the tables.
- `import_files.py` copies the articles, tags, and users from files into the database. It only needs to be run once.

To make an account, run `python make_otp.py` and go to `/new_user/<the code it prints>`. Each code works once.

## Database

The tables are defined in `app/models.py`. Cover images are stored in `app/static/article_img`, and the database only has
their paths.

To change the tables, edit `models.py`, run `flask db migrate -m "describe the change"`, check the file this makes in
`app/migrations/versions`, and run `flask db upgrade`. Commit the new file, and run `flask db upgrade` on the server when
deploying it.

Articles and users are only in the database, not in git, so make backups regularly. Back up `app/static/article_img` too.

```
pg_dump --format=custom --file=backup.dump "$DATABASE_URL"
pg_restore --clean --if-exists --no-owner --dbname="$DATABASE_URL" backup.dump
```

The first command makes a backup. The second one replaces everything in the database with the backup. They need
`DATABASE_URL` to be set in the terminal, which `export $(grep DATABASE_URL .env)` does.

## Tests

Run `pytest` while PostgreSQL is running. The tests make a temporary database and delete it afterwards. Set
`TEST_DATABASE_URL` if your server needs a username and password, the user has to be allowed to create databases.

## Contribute

We welcome any contributions / bugfixes through the issues feature on GitHub. Additionally, if you encounter any errors feel free to raise an issue.