# copies the articles, tags, and users from the files where they used to be stored into the database
# only needs to be run once, the files are not changed
# either everything is imported or nothing is, so it is safe to fix a problem and run it again
from collections import defaultdict
from datetime import datetime, timezone
import json
import os
import sys

from sqlalchemy import func, literal_column, select

from app import app, get_or_make_author
from models import Article, Tag, User, db


def import_tags() -> None:
	with open('app_files/tags.json', 'r') as f:
		for slug, name in json.load(f).items():
			db.session.add(Tag(slug=slug, name=name))
	db.session.flush()


def import_article(path: str, tags: dict[str, Tag]) -> None:
	with open(path, 'r') as f:
		data = json.load(f)
	if f'{data["article_id"]}.json' != os.path.basename(path):
		raise ValueError('article_id does not match the name of the file')
	if not os.path.isfile(data['cover_image_name'].lstrip('/')):
		raise ValueError(f'cover image {data["cover_image_name"]} does not exist')

	published_at = datetime.fromtimestamp(int(data['creation_date_epoch']), timezone.utc)
	# 0 if the article was never edited
	edited_at = datetime.fromtimestamp(int(data['edit_date_epoch']), timezone.utc)
	author = get_or_make_author(data['author'])
	db.session.add(Article(
		id=int(data['article_id']), title=data['title'].strip(), author=author, body=data['body'],
		citation=data['citation'], cover_image_path=data['cover_image_name'],
		cover_image_alt_text=data['cover_image_alt_text'], cover_image_source=data['cover_image_source'],
		published_at=published_at, updated_at=max(published_at, edited_at), tags=[tags[slug] for slug in data['tags']]
	))
	db.session.flush()


def import_articles() -> None:
	tags = {tag.slug: tag for tag in db.session.scalars(select(Tag))}
	for filename in sorted(os.listdir('articles')):
		if not filename.endswith('.json'):
			continue
		try:
			import_article(os.path.join('articles', filename), tags)
		except Exception as err:
			raise ValueError(f'could not import articles/{filename}: {err!r}') from err
	# new articles get ids after the highest existing one
	db.session.execute(select(func.setval(literal_column("'articles_id_seq'"),
	                                      select(func.coalesce(func.max(Article.id), 1)).scalar_subquery())))


def import_users() -> None:
	filenames = sorted(f for f in os.listdir('users') if f.endswith('.txt')) if os.path.isdir('users') else []
	users = []
	for filename in filenames:
		with open(os.path.join('users', filename), 'r') as f:
			lines = f.read().split('\n')
		if len(lines) != 4:
			# these users were already unable to log in
			print(f'WARNING: skipped users/{filename}, it does not have exactly 4 lines')
			continue
		username, password_hash, name, email = lines
		users.append(User(username=username, password_hash=password_hash, name=name, email=email))

	for attribute in ['username', 'email']:
		usernames = defaultdict(list)
		for user in users:
			usernames[getattr(user, attribute).lower()].append(user.username)
		for value, same in usernames.items():
			if len(same) > 1:
				raise ValueError(f'these users have the same {attribute} ({value}): {", ".join(same)}')
	db.session.add_all(users)
	db.session.flush()


# assumes running in ./app
def import_files() -> None:
	for model in [Tag, Article, User]:
		if db.session.scalar(select(func.count()).select_from(model)) > 0:
			raise ValueError(f'the {model.__tablename__} table already has data in it')
	import_tags()
	import_articles()
	import_users()
	db.session.commit()
	for model in [Tag, Article, User]:
		print(f'imported {db.session.scalar(select(func.count()).select_from(model))} {model.__tablename__}')


if __name__ == '__main__':
	with app.app_context():
		try:
			import_files()
		except ValueError as err:
			sys.exit(f'Nothing was imported: {err}')
