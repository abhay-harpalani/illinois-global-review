import time
from datetime import datetime
import os
import os.path
import re
from io import BytesIO
import secrets
from flask import Flask, abort, redirect, url_for, render_template, flash, send_file, make_response
from flask_login import LoginManager, login_user, logout_user, current_user
from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileAllowed, FileRequired
from wtforms import BooleanField, StringField, PasswordField, TextAreaField, SelectMultipleField, FieldList, FormField
from wtforms.validators import DataRequired, EqualTo, Length, Regexp
from typing import List, Any, Dict
from dataclasses import dataclass
from dotenv import load_dotenv, dotenv_values
import bcrypt
from PIL import Image, ImageOps
from random import randint
import json

app = Flask(__name__)

# 16 MB
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
# by default forms can't be submitted if they were opened over an hour ago, which is too short for writing an article
# with no time limit they can be submitted for as long as the user's session lasts
app.config['WTF_CSRF_TIME_LIMIT'] = None

# create .env if it doesn't exist (used for user sessions)
try:
	with open('.env', 'x') as f:
		# set key as 64 character long random string (must be unpredictable, it signs the login cookies)
		f.write(f'SECRET={secrets.token_hex(32)}')
except FileExistsError:
	pass
load_dotenv()

if not os.path.exists('app_files/tags.json'):
	print('tags.json file not present')
	exit(1)


# keys are url subpaths and values are formatted tags names (e.g. north_america: North America)
# always read from the file, since the server can run several processes and any of them may have added a tag
def load_tags() -> Dict[str, str]:
	with open('app_files/tags.json', 'r') as f:
		tag_dict = json.load(f)
	assert isinstance(tag_dict, dict)
	return tag_dict


app.secret_key = dotenv_values('.env')['SECRET']
login_manager = LoginManager()
login_manager.init_app(app)

ALLOWED_IMAGE_EXTENSIONS = ['jpg', 'jpeg', 'png', 'webp', 'avif']
# width in pixels of the widest laptop screens (4K)
MAX_IMAGE_WIDTH = 3840
# from 0 to 95, lower means smaller files but worse quality
JPG_QUALITY = 80


class NewUserForm(FlaskForm):
	# user files store one value per line, so none of these values can contain a line break
	email = StringField('Email Address', validators=[
		DataRequired(), Length(min=7), Regexp(r'[^\r\n]+\Z', message='Must be a single line.')
	])
	name = StringField('Full Name (First Last)', validators=[
		DataRequired(), Length(min=3), Regexp(r'[^\r\n]+\Z', message='Must be a single line.')
	])
	# the username is used as a file name
	username = StringField('Username', validators=[
		DataRequired(), Length(min=4, max=25),
		Regexp(r'[A-Za-z0-9_.-]+\Z', message='Only letters, numbers, dots, dashes, and underscores are allowed.')
	])
	password = PasswordField('Password', validators=[DataRequired(), Length(min=10, max=50)])
	confirm_password = PasswordField('Confirm Password', validators=[
		EqualTo('password', message='Passwords must match.'), Length(min=10)
	])


class LoginForm(FlaskForm):
	username = StringField('Username', validators=[DataRequired(), Length(min=4, max=25)])
	password = PasswordField('Password', validators=[DataRequired(), Length(min=10, max=50)])
	remember_me = BooleanField('Remember Me?')


# all variables in this class correspond to a member variable of the Article class
class ArticleForm(FlaskForm):
	title = StringField('Title', validators=[DataRequired()])
	author = StringField('Author', validators=[DataRequired()])
	body = TextAreaField('Body', validators=[DataRequired()])
	cover_image = FileField('Cover Image')
	cover_image_alt_text = StringField('Cover Image Alt Text', validators=[DataRequired()])
	cover_image_source = StringField('Cover Image Source', validators=[DataRequired()])
	# not required, it may be possible for an article to not need citations
	citation = TextAreaField('Citation')

	# choices is a function so that newly added tags show up, converts dict to list of tuples
	article_tags = SelectMultipleField('Select any relevant tags:', choices=lambda: list(load_tags().items()))


class TagEditForm(FlaskForm):
	new_tag = StringField('Tag Name', validators=[DataRequired()])


@dataclass
class Article:
	title: str
	author: str
	# id of the article, visible in URL
	article_id: str
	# creation date of the article represented as unix epoch time
	creation_date_epoch: str
	# date that the article was last edited
	edit_date_epoch: str
	# tags for the article (north america, europe, asia, africa, south america, oceania)
	# abbreviated to 'na', 'sa', 'eu', 'af', 'as', 'oc'
	tags: List[str]
	# name of cover image so that /static/img/{cover_image_name} points to image location (includes file extension)
	cover_image_name: str
	# alt text for image for screen readers
	cover_image_alt_text: str
	# source text under image
	cover_image_source: str
	# citation at bottom of page, has different format when viewing article page
	citation: str
	# content of the article formatted with html tags
	body: str


# stores information on people allowed to manage articles
@dataclass
class User:
	username: str
	name: str
	# hashed_password automatically salted with bcrypt
	hashed_password: str
	email: str

	''' these 3 properties and get_id() are needed for the login manager '''

	@property
	def is_authenticated(self) -> bool:
		return True

	@property
	def is_active(self) -> bool:
		return True

	@property
	def is_anonymous(self) -> bool:
		return False

	def get_id(self) -> str:
		return self.username


# used for sitemap.xml
@dataclass
class SitemapURL:
	loc: str
	lastmod: str


''' helper functions '''


@login_manager.user_loader
def load_user(user_id: str) -> User | None:
	# user_id can come straight from the login form, don't let it point outside of the users directory
	if re.search(r'[/\\\0]', user_id):
		return None
	try:
		with open(f'users/{user_id}.txt', 'r') as f:
			user_file = f.read()
	except FileNotFoundError:
		print(f'load_user({user_id}): could not find user')
		return None
	user_lines = user_file.split('\n')
	if len(user_lines) != 4:
		print(f'load_user({user_id}): file does not have exactly 4 lines (username, hashed_password, name, email)')
		return None
	username = user_lines[0]
	hashed_password = user_lines[1]
	name = user_lines[2]
	email = user_lines[3]
	return User(username=username, hashed_password=hashed_password, email=email, name=name)


# article_id comes from the URL and is used as a file name
def is_valid_article_id(article_id: str) -> bool:
	return re.fullmatch(r'[A-Za-z0-9_-]+', article_id) is not None


# returns Article object with the given id if found
# otherwise returns None if an error was encountered
def load_article(article_id: str) -> Any | None:
	if not is_valid_article_id(article_id):
		return None
	article_path = f'articles/{article_id}.json'
	try:
		with open(article_path, 'r') as f:
			try:
				# return Article and no error if json is valid
				return json.load(f, object_hook=lambda d: Article(**d))
			except (json.JSONDecodeError, TypeError) as err:
				print(f'load_article: could not parse article with id {article_id}: {err}')
				return None
	except FileNotFoundError:
		print(f'load_article: file not found error for id {article_id}')
		return None


def save_article(article: Article) -> None:
	article_path = f'articles/{article.article_id}.json'
	with open(article_path, 'w') as f:
		f.write(json.dumps(article.__dict__, indent=4))


def get_article_creation_date_str(article: Article) -> str:
	dt = datetime.fromtimestamp(int(article.creation_date_epoch))
	ret = dt.strftime('%B %d, %Y')
	return ret


@app.context_processor
def inject_functions():
	return dict(get_article_creation_date_str=get_article_creation_date_str)


def hash_password(password: str) -> str:
	salt = bcrypt.gensalt()
	pw = bcrypt.hashpw(password.encode('utf-8'), salt)
	return pw.decode('utf-8')


def get_all_articles() -> List[Article]:
	article_list = []
	# traverse through all articles and add them to article_list
	for filename in os.listdir('articles/'):
		full_filename = os.path.join('articles/', filename)
		# only add to article list if it is a file that ends in .json
		if os.path.isfile(full_filename) and full_filename[-len('.json'):] == '.json':
			art = load_article(filename[:-len('.json')])
			if art is None:
				print(f'get_all_articles: error loading article {filename} with path {full_filename}')
				continue
			article_list.append(art)
	# sort article_list in descending order so that most recent articles are towards the top of the page
	article_list.sort(key=lambda article: int(article.creation_date_epoch), reverse=True)
	return article_list


# converts an uploaded image to a compressed jpg that is at most MAX_IMAGE_WIDTH pixels wide
# raises an exception if the file is not a valid image
def convert_to_jpg(image_file) -> bytes:
	image = Image.open(image_file, formats=['JPEG', 'PNG', 'WEBP', 'AVIF'])
	# keep the color profile so that colors don't change, greyscale and CMYK profiles don't work after converting to RGB
	color_profile = image.info.get('icc_profile') if image.mode in ('RGB', 'RGBA', 'P') else None
	# phones save photos sideways with a note on how to rotate them, the note is lost when converting
	image = ImageOps.exif_transpose(image)
	if image.width > MAX_IMAGE_WIDTH:
		new_height = max(1, round(image.height * MAX_IMAGE_WIDTH / image.width))
		image = image.resize((MAX_IMAGE_WIDTH, new_height), Image.Resampling.LANCZOS)
	if image.has_transparency_data:
		# jpgs can't be transparent, use the background color of the site (--igr-tan in styles.css)
		image = image.convert('RGBA')
		background = Image.new('RGBA', image.size, '#fffbf6')
		image = Image.alpha_composite(background, image)

	output = BytesIO()
	image.convert('RGB').save(output, 'JPEG', quality=JPG_QUALITY, optimize=True, progressive=True,
	                          icc_profile=color_profile)
	return output.getvalue()


# one-time passcodes that have not been used yet
def load_otp_list() -> List[str]:
	try:
		with open('new_user_otp_list.txt', 'r') as f:
			return f.read().split()
	except FileNotFoundError:
		# no passcodes have been made yet
		return []


''' error pages '''


@app.errorhandler(403)
def forbidden(err):
	return render_template('403.html', current_user=current_user), 403


@app.errorhandler(404)
def page_not_found(err):
	return render_template('404.html', current_user=current_user), 404


''' routing functions '''


# files in 'static' folder automatically served
@app.route('/', methods=['GET'])
def index():
	article_list = get_all_articles()
	# 2 most recent articles go in big cards at top of home page
	articles_big_card = article_list[:2]
	# the 15 articles after that (5 rows of 3 articles) go in small cards on home page
	# articles_small_card is a list of lists, where each inner element is a row of Article objects to be displayed
	articles_small_card = [article_list[i:i + 3] for i in range(2, min(17, len(article_list)), 3)]
	return render_template('index.html', title='Home', articles_big_card=articles_big_card,
	                       articles_small_card=articles_small_card, url_to_tag_dict=load_tags(),
	                       current_user=current_user)


@app.route('/articles/<article_id>.html', methods=['GET'])
def articles(article_id: str):
	# load article and redirect to edit page if it does not exist
	article = load_article(article_id)
	if article is None:
		if current_user.is_authenticated and is_valid_article_id(article_id):
			return redirect(url_for('edit', article_id=article_id))
		abort(404)
	return render_template('article.html', title=article.title, article=article, current_user=current_user)


# tagged articles
# includes continents (north america, south america, asia, etc.) and topics (international relations, wildlife, etc.)
@app.route('/tags/<requested_tag>', methods=['GET'])
def tags(requested_tag: str):
	# get requested tag as formatted string
	# for example 'North America' rather than 'north_america'
	url_to_tag_dict = load_tags()
	if requested_tag not in url_to_tag_dict:
		print('error: tag not found')
		return redirect('/')
	formatted_tag = url_to_tag_dict[requested_tag]

	# get_all_articles is already sorted so that the most recent articles are towards front of list
	tagged_article_list = [art for art in get_all_articles() if requested_tag in art.tags]
	tagged_articles = [tagged_article_list[i:i + 3] for i in range(0, len(tagged_article_list), 3)]
	return render_template('tag.html', title=formatted_tag, tagged_articles=tagged_articles,
	                       current_user=current_user)


@app.route('/edit_tags/', methods=['GET', 'POST'])
def edit_tags():
	if not current_user.is_authenticated:
		abort(403)
	form = TagEditForm()
	if form.validate_on_submit():
		# edit tag list
		url_to_tag_dict = load_tags()
		tag_name = form.new_tag.data.strip()
		# only keep characters that are safe in a URL, for example 'War & Peace' becomes 'war_peace'
		url_name = re.sub(r'[^a-z0-9]+', '_', tag_name.lower()).strip('_')
		if not url_name:
			flash('Tag names must contain at least one letter or number.', 'danger')
		elif url_name in url_to_tag_dict:
			flash('That tag already exists, please pick a different one.', 'danger')
		else:
			url_to_tag_dict[url_name] = tag_name
			with open('app_files/tags.json', 'w') as f:
				f.write(json.dumps(url_to_tag_dict, indent=4))
			return redirect(url_for('dashboard'))
	# serve form page
	return render_template('edit_tags.html', form=form, current_user=current_user)


@app.route('/directory/', methods=['GET'])
def directory():
	article_list = get_all_articles()
	return render_template('directory.html', article_list=article_list, current_user=current_user)


@app.route('/edit/<article_id>.html', methods=['GET', 'POST'])
@app.route('/edit/', methods=['GET', 'POST'])
def edit(article_id: str = None):
	if not current_user.is_authenticated:
		abort(403)
	if article_id is None:
		# called /edit/ (new article)
		article_id = str(randint(0, 2 ** 31))
	elif not is_valid_article_id(article_id):
		abort(404)

	# None if this is a new article
	old_article = load_article(article_id)
	# populate form with the existing article (submitted values take priority over the existing ones)
	form = ArticleForm(obj=old_article)
	if old_article is not None and not form.is_submitted():
		form.article_tags.data = old_article.tags

	# these need to be set before the form is validated
	image_allowed = FileAllowed(ALLOWED_IMAGE_EXTENSIONS,
	                            'Please upload one of these file types: ' + ', '.join(ALLOWED_IMAGE_EXTENSIONS))
	if old_article is None:
		form.cover_image.validators = [FileRequired('Please upload a cover image.'), image_allowed]
	else:
		# keep the current image if a new one isn't uploaded
		form.cover_image.validators = [image_allowed]

	new_image = None
	is_valid = form.validate_on_submit()
	if is_valid and form.cover_image.data:
		try:
			new_image = convert_to_jpg(form.cover_image.data)
		except Exception as err:
			print(f'edit: could not convert cover image for id {article_id}: {err}')
			flash('The cover image could not be read, please try a different file.', 'danger')
			is_valid = False

	if is_valid:
		now = str(int(time.time()))
		# only update creation date if we are creating a new article
		# if editing an existing article keep date the same
		creation_date_epoch = now if old_article is None else old_article.creation_date_epoch

		# handle cover image
		if new_image is not None:
			# this is a new article or we are editing the image in an existing article
			cover_image_path = f'static/article_img/{article_id}.jpg'
			with open(cover_image_path, 'wb') as f:
				f.write(new_image)
			cover_image_name = '/' + cover_image_path
		else:
			# this is an existing article and the image is not being edited
			# keep cover_image_name the same
			cover_image_name = old_article.cover_image_name

		article = Article(title=form.title.data, author=form.author.data, article_id=article_id,
		                  creation_date_epoch=creation_date_epoch, edit_date_epoch=now, tags=form.article_tags.data,
		                  cover_image_name=cover_image_name, cover_image_alt_text=form.cover_image_alt_text.data,
		                  cover_image_source=form.cover_image_source.data, citation=form.citation.data,
		                  body=form.body.data)
		save_article(article)
		return redirect(url_for('articles', article_id=article.article_id))
	return render_template('edit.html', form=form, article=old_article, article_id=article_id,
	                       current_user=current_user)


@app.route('/login/', methods=['GET', 'POST'])
def login():
	form = LoginForm()
	if form.validate_on_submit():
		username = form.username.data
		password = form.password.data
		remember_me = form.remember_me.data

		# user is None if the account doesn't exist
		user = load_user(username)
		if user is None or not bcrypt.checkpw(password.encode('utf-8'), user.hashed_password.encode('utf-8')):
			flash('Invalid username or password.', 'danger')
		else:
			login_user(user, remember=remember_me)
			return redirect(url_for('dashboard'))
	return render_template('login.html', form=form, current_user=current_user)


@app.route('/logout/', methods=['GET', 'POST'])
def logout():
	logout_user()
	return redirect('/')


@app.route('/new_user/<new_user_otp>', methods=['GET', 'POST'])
def new_user(new_user_otp):
	if new_user_otp not in load_otp_list():
		abort(403)

	form = NewUserForm()
	if form.validate_on_submit():
		email = form.email.data
		name = form.name.data
		username = form.username.data
		password = form.password.data

		if os.path.isfile(f'users/{username}.txt'):
			# user tried to create username that already exists
			flash('That username already exists, please pick a different one.', 'danger')
			form.username.data = ''
		else:
			user_filename = f'users/{username}.txt'
			hashed_password = hash_password(password)
			with open(user_filename, 'w') as f:
				f.write(username + '\n' + hashed_password + '\n' + name + '\n' + email)

			# automatically log in user after they create an account
			user = load_user(username)
			login_user(user)

			# the passcode can't be used again
			remaining_otps = [otp for otp in load_otp_list() if otp != new_user_otp]
			with open('new_user_otp_list.txt', 'w') as f:
				f.write(''.join(otp + '\n' for otp in remaining_otps))

			return redirect(url_for('dashboard'))
	return render_template('new_user.html', form=form, otp=new_user_otp, current_user=current_user)


@app.route('/dashboard/', methods=['GET'])
def dashboard():
	if not current_user.is_authenticated:
		abort(403)
	return render_template('dashboard.html', article_list=get_all_articles(), current_user=current_user)


@app.route('/about_us/', methods=['GET'])
def about_us():
	return render_template('about_us.html', title='About Us')


@app.route('/robots.txt', methods=['GET'])
def robots():
	return send_file('static/txt/robots.txt')


@app.route('/sitemap.xml', methods=['GET'])
def sitemap():
	sitemap_urls = []
	all_articles = get_all_articles()

	for art in all_articles:
		# for example https://globalreview.web.illinois.edu/articles/123.html
		art_loc = url_for('articles', article_id=art.article_id, _external=True)
		# edit_date_epoch is 0 for articles that have not been edited since edit dates started being saved
		last_mod_epoch = max(int(art.creation_date_epoch), int(art.edit_date_epoch))
		# formatted as YYYY-MM-DD, for example 2024-12-31
		art_last_mod = time.strftime('%Y-%m-%d', time.localtime(last_mod_epoch))
		obj = SitemapURL(loc=art_loc, lastmod=art_last_mod)
		sitemap_urls.append(obj)

	template = render_template('sitemap.html', sitemap_urls=sitemap_urls)
	response = make_response(template)
	response.headers['Content-Type'] = 'application/xml'
	return response


if __name__ == '__main__':
	app.run(host='0.0.0.0', port=5010, debug=False)
