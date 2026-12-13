import io
import json
import os
import re
import secrets
import sys

import psycopg
import pytest
from PIL import Image, ImageCms
from psycopg import sql
from sqlalchemy import func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError

APP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'app')
# any database on a running postgres server, it is only used to make and delete a temporary database
TEST_DATABASE_URL = os.environ.get('TEST_DATABASE_URL', 'postgresql:///postgres')

USERNAME = 'test_user'
PASSWORD = 'correct-password'


# the tests run in a temporary database, so they never touch the real one
@pytest.fixture(scope='session')
def database_url():
	name = f'igr_test_{secrets.token_hex(4)}'
	with psycopg.connect(TEST_DATABASE_URL, autocommit=True) as connection:
		connection.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(name)))
		yield make_url(TEST_DATABASE_URL).set(database=name).render_as_string(hide_password=False)
		connection.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))


# the app opens its files relative to the current directory, so it is imported inside of a temporary directory
@pytest.fixture(scope='session')
def webapp(database_url, tmp_path_factory):
	os.environ['DATABASE_URL'] = database_url
	os.chdir(tmp_path_factory.mktemp('app'))
	sys.path.insert(0, APP_DIR)
	import app as webapp
	from flask_migrate import upgrade

	webapp.app.config['TESTING'] = True
	webapp.app.config['WTF_CSRF_ENABLED'] = False
	with webapp.app.app_context():
		upgrade()
	yield webapp
	with webapp.app.app_context():
		webapp.db.engine.dispose()


# every test starts with no articles or users and these 3 tags
@pytest.fixture
def db(webapp, tmp_path, monkeypatch):
	os.makedirs(tmp_path / 'static/article_img')
	monkeypatch.chdir(tmp_path)
	with webapp.app.app_context():
		tables = ', '.join(table.name for table in webapp.db.metadata.sorted_tables)
		webapp.db.session.execute(text(f'TRUNCATE {tables} RESTART IDENTITY'))
		for slug, name in [('europe', 'Europe'), ('asia', 'Asia'), ('africa', 'Africa')]:
			webapp.db.session.add(webapp.Tag(slug=slug, name=name))
		webapp.db.session.commit()
	return webapp.db


@pytest.fixture
def client(webapp, db):
	return webapp.app.test_client()


@pytest.fixture
def user(webapp, db):
	with webapp.app.app_context():
		db.session.add(webapp.User(username=USERNAME, name='Test User', email='test@example.com',
		                           password_hash=webapp.hash_password(PASSWORD)))
		db.session.commit()


@pytest.fixture
def staff(client, user):
	assert login(client, PASSWORD).status_code == 302
	return client


@pytest.fixture
def signup_code(webapp, db):
	from make_otp import make_otp
	with webapp.app.app_context():
		return make_otp()


def login(client, password, username=USERNAME):
	return client.post('/login/', data={'username': username, 'password': password})


def is_logged_in(client) -> bool:
	return client.get('/dashboard/').status_code == 200


def make_image(image_format='JPEG', size=(60, 40), color='red', mode='RGB', **options):
	file = io.BytesIO()
	Image.new(mode, size, color).save(file, image_format, **options)
	file.seek(0)
	return file


def article_data(**changes):
	data = {
		'title': 'test title', 'author': 'test author', 'body': '<p>test body</p>', 'citation': '',
		'cover_image_alt_text': 'alt', 'cover_image_source': 'https://example.com', 'article_tags': ['asia', 'europe'],
		'cover_image': (make_image(), 'cover.jpg'),
	}
	data.update(changes)
	return {k: v for k, v in data.items() if v is not None}


# columns of an article, or None if it doesn't exist
def read_article(article_id=1):
	import app as webapp
	with webapp.app.app_context():
		article = webapp.db.session.get(webapp.Article, article_id)
		if article is None:
			return None
		columns = {column.name: getattr(article, column.name) for column in webapp.Article.__table__.columns}
		return {**columns, 'author': article.author.name, 'tags': [tag.slug for tag in article.tags]}


def count(model_name) -> int:
	import app as webapp
	with webapp.app.app_context():
		return webapp.db.session.scalar(select(func.count()).select_from(getattr(webapp, model_name)))


''' login and users '''


def test_login_with_correct_password(client, user):
	assert login(client, PASSWORD).location == '/dashboard/'
	assert is_logged_in(client)


@pytest.mark.parametrize('username, password', [
	(USERNAME, 'wrong-password'),
	('nobody', PASSWORD),
	("' OR 1=1 --", PASSWORD),
])
def test_login_rejected(client, user, username, password):
	response = login(client, password, username)
	assert 'Invalid username or password.' in response.text
	assert not is_logged_in(client)


def test_username_is_not_case_sensitive(client, user):
	assert login(client, PASSWORD, USERNAME.upper()).status_code == 302


# what cookies contained before the database was added
def test_old_login_cookie_is_ignored(client, user):
	with client.session_transaction() as session:
		session['_user_id'] = USERNAME
	assert not is_logged_in(client)


def test_logout(staff):
	staff.get('/logout/')
	assert not is_logged_in(staff)


@pytest.mark.parametrize('url', ['/dashboard/', '/edit/', '/edit/1.html', '/edit_tags/', '/new_user/123'])
def test_403_when_logged_out(client, url):
	assert client.get(url).status_code == 403


NEW_USER = {'email': 'new@example.com', 'name': 'New User', 'username': 'new_user', 'password': PASSWORD,
            'confirm_password': PASSWORD}


def test_signup_code_works_once(webapp, client, signup_code):
	assert client.post(f'/new_user/{signup_code}', data=NEW_USER).location == '/dashboard/'
	assert is_logged_in(client)
	assert client.get(f'/new_user/{signup_code}').status_code == 403
	client.get('/logout/')
	assert login(client, PASSWORD, 'new_user').status_code == 302
	with webapp.app.app_context():
		code = webapp.db.session.scalars(select(webapp.SignupCode)).one()
		assert code.used_by_id == webapp.db.session.scalars(select(webapp.User)).one().id
		assert signup_code not in code.code_hash


@pytest.mark.parametrize('changes, message', [
	({'confirm_password': 'something-else'}, 'Passwords must match.'),
	({'username': '../articles/x'}, 'Only letters'),
])
def test_new_user_errors_are_shown(client, signup_code, changes, message):
	assert message in client.post(f'/new_user/{signup_code}', data={**NEW_USER, **changes}).text
	assert count('User') == 0


@pytest.mark.parametrize('changes', [{'username': USERNAME.upper()}, {'email': 'TEST@example.com'}])
def test_username_and_email_have_to_be_unique(client, user, signup_code, changes):
	assert 'already exists' in client.post(f'/new_user/{signup_code}', data={**NEW_USER, **changes}).text
	assert count('User') == 1
	# the code can still be used
	assert client.post(f'/new_user/{signup_code}', data=NEW_USER).status_code == 302


''' articles '''


def test_new_article(staff):
	assert staff.post('/edit/', data=article_data()).location == '/articles/1.html'
	article = read_article()
	assert article['cover_image_path'] == '/static/article_img/1.jpg'
	assert article['tags'] == ['europe', 'asia']
	assert os.path.isfile('static/article_img/1.jpg')
	assert 'test title' in staff.get('/articles/1.html').text
	assert 'test title' in staff.get('/').text
	assert staff.post('/edit/', data=article_data()).location == '/articles/2.html'


def test_articles_share_an_author(staff):
	staff.post('/edit/', data=article_data(author='Ethan Bello'))
	staff.post('/edit/', data=article_data(author=' Ethan  Bello '))
	assert read_article(1)['author'] == read_article(2)['author'] == 'Ethan Bello'
	assert count('Author') == 1


def test_home_page_shows_the_newest_17_articles_in_order(webapp, client):
	with webapp.app.app_context():
		author = webapp.Author(name='a')
		for i in range(1, 21):
			webapp.db.session.add(webapp.Article(
				title=f'title-{i:02}', author=author, body='', cover_image_path='', cover_image_alt_text='',
				cover_image_source='', published_at=webapp.datetime(2025, 1, i, tzinfo=webapp.timezone.utc)
			))
		webapp.db.session.commit()
	titles = re.findall(r'title-(\d\d)', client.get('/').text)
	assert titles == [f'{i:02}' for i in range(20, 3, -1)]


@pytest.mark.parametrize('changes, message', [
	({'cover_image': None}, 'Please upload a cover image.'),
	({'cover_image': (io.BytesIO(b'<script>'), 'page.html')}, 'Please upload one of these file types'),
	({'cover_image': (io.BytesIO(b'not an image'), 'cover.jpg')}, 'The cover image could not be read'),
	({'title': ''}, 'Title: This field is required.'),
])
def test_new_article_errors_are_shown(staff, changes, message):
	assert message in staff.post('/edit/', data=article_data(**changes)).text
	assert count('Article') == 0
	assert os.listdir('static/article_img') == []


def upload_image(staff, file, filename) -> Image.Image:
	response = staff.post('/edit/', data=article_data(cover_image=(file, filename)))
	assert response.location == '/articles/1.html'
	assert os.listdir('static/article_img') == ['1.jpg']
	image = Image.open('static/article_img/1.jpg')
	assert (image.format, image.mode) == ('JPEG', 'RGB')
	return image


def is_close(color, expected) -> bool:
	return all(abs(a - b) <= 6 for a, b in zip(color, expected))


@pytest.mark.parametrize('image_format, filename', [
	('JPEG', 'a.JPG'), ('JPEG', 'a.jpeg'), ('PNG', 'a.png'), ('WEBP', 'a.webp'), ('AVIF', 'a.avif'),
])
def test_image_is_converted_to_jpg(staff, image_format, filename):
	image = upload_image(staff, make_image(image_format), filename)
	assert image.size == (60, 40)
	assert is_close(image.getpixel((30, 20)), (255, 0, 0))


@pytest.mark.parametrize('size, expected', [
	((7680, 400), (3840, 200)), ((3840, 100), (3840, 100)), ((100, 5000), (100, 5000)),
])
def test_wide_images_are_downsized(staff, size, expected):
	assert upload_image(staff, make_image(size=size), 'a.jpg').size == expected


def test_transparent_image_gets_site_background(staff):
	image = upload_image(staff, make_image('PNG', mode='RGBA', color=(0, 0, 0, 0)), 'a.png')
	assert is_close(image.getpixel((30, 20)), (255, 251, 246))


def test_cmyk_image(staff):
	image = upload_image(staff, make_image(mode='CMYK', color=(0, 255, 255, 0)), 'a.jpg')
	assert is_close(image.getpixel((30, 20)), (255, 0, 0))


def test_sideways_photo_is_rotated_and_loses_metadata(staff):
	exif = Image.Exif()
	exif[0x0112] = 6  # orientation: rotate 90 degrees
	exif[0x010F] = 'camera maker'
	image = upload_image(staff, make_image(exif=exif), 'a.jpg')
	assert image.size == (40, 60)
	assert len(image.getexif()) == 0


def test_color_profile_is_kept(staff):
	profile = ImageCms.ImageCmsProfile(ImageCms.createProfile('sRGB')).tobytes()
	assert upload_image(staff, make_image('PNG', icc_profile=profile), 'a.png').info['icc_profile'] == profile


def test_bad_image_does_not_change_existing_article(staff):
	staff.post('/edit/', data=article_data())
	old = read_article()
	with open('static/article_img/1.jpg', 'rb') as f:
		old_image = f.read()
	staff.post('/edit/1.html', data=article_data(title='new', cover_image=(io.BytesIO(old_image[:200]), 'a.jpg')))
	assert read_article() == old
	with open('static/article_img/1.jpg', 'rb') as f:
		assert f.read() == old_image


def test_edit_article(staff):
	staff.post('/edit/', data=article_data())
	old = read_article()

	page = staff.get('/edit/1.html').text
	assert 'action="/edit/1.html"' in page
	assert 'test title' in page
	assert 'value="test author"' in page
	assert re.findall(r'<option selected value="(\w+)"', page) == ['europe', 'asia']

	staff.post('/edit/1.html', data=article_data(title='new title', author='new author', cover_image=None,
	                                             article_tags=None))
	new = read_article()
	assert new['title'] == 'new title'
	assert new['author'] == 'new author'
	assert new['tags'] == []
	assert new['cover_image_path'] == old['cover_image_path']
	assert new['published_at'] == old['published_at']
	assert new['updated_at'] > old['updated_at']


def test_editing_missing_article(staff):
	assert staff.get('/edit/123.html').status_code == 404
	assert staff.post('/edit/123.html', data=article_data()).status_code == 404
	assert count('Article') == 0


def test_failed_edit_keeps_submitted_values(staff):
	staff.post('/edit/', data=article_data())
	page = staff.post('/edit/1.html', data=article_data(title='', author='new author', article_tags=['africa'])).text
	assert 'new author' in page
	assert re.findall(r'<option selected value="(\w+)"', page) == ['africa']


def test_image_source_is_only_a_link_if_it_is_a_url(staff):
	staff.post('/edit/', data=article_data(cover_image_source='Designed by Author'))
	page = staff.get('/articles/1.html').text
	assert 'Image Source: Designed by Author' in page
	assert 'href="Designed by Author"' not in page


''' tags '''


def test_new_tag(staff):
	staff.post('/edit_tags/', data={'new_tag': ' War/Peace? '})
	assert 'War/Peace?' in staff.get('/edit/').text
	assert staff.get('/tags/war_peace').status_code == 200
	assert 'already exists' in staff.post('/edit_tags/', data={'new_tag': 'war peace'}).text
	assert 'at least one letter' in staff.post('/edit_tags/', data={'new_tag': '???'}).text


def test_tag_page_only_shows_tagged_articles(staff):
	staff.post('/edit/', data=article_data())
	assert 'test title' in staff.get('/tags/asia').text
	assert 'test title' not in staff.get('/tags/africa').text


''' public pages '''


def test_landing_page_with_no_articles(client):
	index = client.get('/')
	assert index.status_code == 200
	assert '<title>UIUC IGR | Home</title>' in index.text


@pytest.mark.parametrize('url', ['/nope', '/articles/999.html', '/articles/%00.html', f'/articles/{2 ** 63}.html'])
def test_404(client, url):
	response = client.get(url)
	assert response.status_code == 404
	assert '404 Error: Page Not Found' in response.text


def test_text_the_database_cannot_store(client):
	assert client.get('/tags/%00').status_code == 400


def test_sitemap_links_work(staff):
	staff.post('/edit/', data=article_data())
	sitemap = staff.get('/sitemap.xml').text
	assert 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"' in sitemap
	links = re.findall('<loc>(.*?)</loc>', sitemap)
	assert links == ['http://localhost/articles/1.html']
	assert staff.get(links[0]).status_code == 200


''' database '''


# fails if models.py was changed without making a migration
def test_migrations_match_models(webapp, db):
	from flask_migrate import check
	with webapp.app.app_context():
		check()


def test_deleting_an_article_keeps_its_author_and_tags(webapp, staff):
	staff.post('/edit/', data=article_data())
	with webapp.app.app_context():
		webapp.db.session.execute(text('DELETE FROM articles'))
		webapp.db.session.commit()
		assert webapp.db.session.scalar(text('SELECT count(*) FROM article_tags')) == 0
	assert count('Author') == 1
	assert count('Tag') == 3


@pytest.mark.parametrize('statement', ['DELETE FROM authors', 'DELETE FROM tags', "UPDATE articles SET title = ' '"])
def test_database_rejects_breaking_an_article(webapp, staff, statement):
	staff.post('/edit/', data=article_data())
	with webapp.app.app_context(), pytest.raises(IntegrityError):
		webapp.db.session.execute(text(statement))


''' importing the old files '''


@pytest.fixture
def old_files(webapp, db):
	for folder in ['articles', 'users', 'app_files']:
		os.mkdir(folder)
	with webapp.app.app_context():
		db.session.execute(text('DELETE FROM tags'))
		db.session.commit()
	with open('app_files/tags.json', 'w') as f:
		json.dump({'europe': 'Europe', 'asia': 'Asia'}, f)
	with open('users/old_user.txt', 'w') as f:
		f.write('\n'.join(['old_user', webapp.hash_password(PASSWORD), 'Old User', 'old@example.com']))
	write_old_article('500')


def write_old_article(article_id, **changes):
	image_path = f'static/article_img/{article_id}.jpg'
	with open(image_path, 'wb') as f:
		f.write(make_image().read())
	with open(f'articles/{article_id}.json', 'w') as f:
		json.dump({
			'title': 'old title ', 'author': 'Old Author ', 'article_id': article_id,
			'creation_date_epoch': '1700000000', 'edit_date_epoch': '0', 'tags': ['asia'],
			'cover_image_name': '/' + image_path, 'cover_image_alt_text': 'alt', 'cover_image_source': 'source',
			'citation': '', 'body': '<p>old body</p>', **changes
		}, f)


def run_import(webapp):
	from import_files import import_files
	with webapp.app.app_context():
		import_files()


def test_import(webapp, client, old_files):
	run_import(webapp)
	article = read_article(500)
	assert (article['title'], article['author'], article['tags']) == ('old title', 'Old Author', ['asia'])
	assert article['published_at'] == article['updated_at']
	assert article['published_at'].timestamp() == 1700000000
	assert login(client, PASSWORD, 'old_user').status_code == 302
	assert client.post('/edit/', data=article_data()).location == '/articles/501.html'
	with pytest.raises(ValueError, match='already has data'):
		run_import(webapp)


def test_import_is_all_or_nothing(webapp, old_files):
	write_old_article('600', tags=['missing_tag'])
	with pytest.raises(ValueError, match='articles/600.json'):
		run_import(webapp)
	assert count('Article') == count('Tag') == count('User') == 0


def test_import_with_shared_email(webapp, old_files):
	with open('users/second.txt', 'w') as f:
		f.write('second\nhash\nSecond User\nOLD@example.com')
	with pytest.raises(ValueError, match='same email .*old_user, second'):
		run_import(webapp)
