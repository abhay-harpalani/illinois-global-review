import io
import json
import os
import re
import shutil

import pytest
from PIL import Image, ImageCms

# the app opens its files relative to the current directory, so it is imported inside of a temporary directory
# this way the tests never touch the real articles, users, or tags
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL_TAGS_PATH = os.path.join(REPO_ROOT, 'app', 'app_files', 'tags.json')

USERNAME = 'test_user'
PASSWORD = 'correct-password'


@pytest.fixture
def webapp(tmp_path, monkeypatch):
	for folder in ['articles', 'users', 'static/article_img', 'app_files']:
		os.makedirs(tmp_path / folder)
	shutil.copy(REAL_TAGS_PATH, tmp_path / 'app_files' / 'tags.json')
	monkeypatch.chdir(tmp_path)

	import app as package
	package.app.config['TESTING'] = True
	package.app.config['WTF_CSRF_ENABLED'] = False
	return package


@pytest.fixture
def client(webapp):
	return webapp.app.test_client()


@pytest.fixture
def user(webapp):
	with open(f'users/{USERNAME}.txt', 'w') as f:
		f.write('\n'.join([USERNAME, webapp.hash_password(PASSWORD), 'Test User', 'test@example.com']))


@pytest.fixture
def staff(client, user):
	assert login(client, PASSWORD).status_code == 302
	return client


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


def read_article(article_id='123'):
	with open(f'articles/{article_id}.json') as f:
		return json.load(f)


''' login and users '''


def test_login_with_correct_password(client, user):
	assert login(client, PASSWORD).location == '/dashboard/'
	assert is_logged_in(client)


@pytest.mark.parametrize('username, password', [
	(USERNAME, 'wrong-password'),
	('nobody', PASSWORD),
	(f'../users/{USERNAME}', PASSWORD),
])
def test_login_rejected(client, user, username, password):
	response = login(client, password, username)
	assert 'Invalid username or password.' in response.text
	assert not is_logged_in(client)


def test_logout(staff):
	staff.get('/logout/')
	assert not is_logged_in(staff)


@pytest.mark.parametrize('url', ['/dashboard/', '/edit/', '/edit/123.html', '/edit_tags/', '/new_user/123'])
def test_403_when_logged_out(client, url):
	assert client.get(url).status_code == 403


def test_new_user_otp_works_once(webapp, client):
	otp, other_otp = webapp.make_otp(), webapp.make_otp()
	data = {'email': 'new@example.com', 'name': 'New User', 'username': 'new_user', 'password': PASSWORD,
	        'confirm_password': PASSWORD}
	assert client.post(f'/new_user/{otp}', data=data).location == '/dashboard/'
	assert is_logged_in(client)
	assert client.get(f'/new_user/{otp}').status_code == 403
	assert client.get(f'/new_user/{other_otp}').status_code == 200
	client.get('/logout/')
	assert login(client, PASSWORD, 'new_user').status_code == 302


@pytest.mark.parametrize('changes, message', [
	({'confirm_password': 'something-else'}, 'Passwords must match.'),
	({'username': '../articles/x'}, 'Only letters'),
	({'name': 'New\nUser'}, 'Must be a single line.'),
])
def test_new_user_errors_are_shown(webapp, client, changes, message):
	data = {'email': 'new@example.com', 'name': 'New User', 'username': 'new_user', 'password': PASSWORD,
	        'confirm_password': PASSWORD}
	response = client.post(f'/new_user/{webapp.make_otp()}', data={**data, **changes})
	assert message in response.text
	assert os.listdir('users') == []


''' articles '''


def test_new_article(staff):
	assert staff.post('/edit/123.html', data=article_data()).location == '/articles/123.html'
	assert read_article()['cover_image_name'] == '/static/article_img/123.jpg'
	assert os.path.isfile('static/article_img/123.jpg')
	assert 'test title' in staff.get('/articles/123.html').text
	assert 'test title' in staff.get('/').text


@pytest.mark.parametrize('changes, message', [
	({'cover_image': None}, 'Please upload a cover image.'),
	({'cover_image': (io.BytesIO(b'<script>'), 'page.html')}, 'Please upload one of these file types'),
	({'cover_image': (io.BytesIO(b'not an image'), 'cover.jpg')}, 'The cover image could not be read'),
	({'title': ''}, 'Title: This field is required.'),
])
def test_new_article_errors_are_shown(staff, changes, message):
	assert message in staff.post('/edit/123.html', data=article_data(**changes)).text
	assert os.listdir('articles') == []
	assert os.listdir('static/article_img') == []


def upload_image(staff, file, filename) -> Image.Image:
	response = staff.post('/edit/123.html', data=article_data(cover_image=(file, filename)))
	assert response.location == '/articles/123.html'
	assert read_article()['cover_image_name'] == '/static/article_img/123.jpg'
	assert os.listdir('static/article_img') == ['123.jpg']
	image = Image.open('static/article_img/123.jpg')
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
	staff.post('/edit/123.html', data=article_data())
	old = read_article()
	with open('static/article_img/123.jpg', 'rb') as f:
		old_image = f.read()
	staff.post('/edit/123.html', data=article_data(title='new', cover_image=(io.BytesIO(old_image[:200]), 'a.jpg')))
	assert read_article() == old
	with open('static/article_img/123.jpg', 'rb') as f:
		assert f.read() == old_image


def test_edit_article(staff):
	staff.post('/edit/123.html', data=article_data())
	old = read_article()
	old['creation_date_epoch'] = '1000000000'
	with open('articles/123.json', 'w') as f:
		json.dump(old, f)

	page = staff.get('/edit/123.html').text
	assert 'test title' in page
	assert re.findall(r'<option selected value="(\w+)"', page) == ['europe', 'asia']

	staff.post('/edit/123.html', data=article_data(title='new title', cover_image=None, article_tags=None))
	new = read_article()
	assert new['title'] == 'new title'
	assert new['tags'] == []
	assert new['cover_image_name'] == old['cover_image_name']
	assert new['creation_date_epoch'] == '1000000000'
	assert int(new['edit_date_epoch']) > 1000000000


def test_failed_edit_keeps_submitted_values(staff):
	staff.post('/edit/123.html', data=article_data())
	page = staff.post('/edit/123.html', data=article_data(title='', author='new author', article_tags=['africa'])).text
	assert 'new author' in page
	assert re.findall(r'<option selected value="(\w+)"', page) == ['africa']


def test_image_source_is_only_a_link_if_it_is_a_url(staff):
	staff.post('/edit/123.html', data=article_data(cover_image_source='Designed by Author'))
	page = staff.get('/articles/123.html').text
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
	staff.post('/edit/123.html', data=article_data())
	assert 'test title' in staff.get('/tags/asia').text
	assert 'test title' not in staff.get('/tags/africa').text


def test_tag_added_by_another_process(client):
	with open('app_files/tags.json') as f:
		tags = json.load(f)
	tags['new_tag'] = 'New Tag'
	with open('app_files/tags.json', 'w') as f:
		json.dump(tags, f)
	assert client.get('/tags/new_tag').status_code == 200


''' public pages '''


def test_landing_page_with_no_articles(client):
	index = client.get('/')
	assert index.status_code == 200
	assert '<title>UIUC IGR | Home</title>' in index.text


@pytest.mark.parametrize('url', ['/nope', '/articles/999.html', '/articles/%00.html'])
def test_404(client, url):
	response = client.get(url)
	assert response.status_code == 404
	assert '404 Error: Page Not Found' in response.text


def test_broken_article_does_not_break_other_pages(client):
	with open('articles/1.json', 'w') as f:
		f.write('{"title": "missing everything else"}')
	with open('articles/2.json', 'w') as f:
		f.write('not json')
	assert client.get('/').status_code == 200


def test_sitemap_links_work(staff):
	staff.post('/edit/123.html', data=article_data())
	sitemap = staff.get('/sitemap.xml').text
	assert 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"' in sitemap
	links = re.findall('<loc>(.*?)</loc>', sitemap)
	assert links == ['http://localhost/articles/123.html']
	assert staff.get(links[0]).status_code == 200
