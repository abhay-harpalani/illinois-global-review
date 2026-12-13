from datetime import datetime, timezone
from hashlib import sha256
import os
import os.path
import re
from io import BytesIO
import secrets
from zoneinfo import ZoneInfo
from flask import Flask, abort, redirect, url_for, render_template, flash, send_file, make_response
from flask_login import LoginManager, login_user, logout_user, current_user
from flask_migrate import Migrate
from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileAllowed, FileRequired
from sqlalchemy import func, literal_column, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm import defer, joinedload, selectinload
from werkzeug.routing import IntegerConverter
from wtforms import BooleanField, StringField, PasswordField, TextAreaField, SelectMultipleField
from wtforms.validators import DataRequired, EqualTo, Length, Regexp
from typing import List
from dataclasses import dataclass
from dotenv import load_dotenv, dotenv_values
import bcrypt
from PIL import Image, ImageOps

from models import Article, Author, SignupCode, Tag, User, db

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


def get_database_url() -> URL:
	if 'DATABASE_URL' not in os.environ:
		raise RuntimeError('DATABASE_URL is missing from the .env file, see README.md for how to set up the database')
	# the part before :// is set here so that both postgres:// and postgresql:// work
	return make_url(os.environ['DATABASE_URL']).set(drivername='postgresql+psycopg')


app.config['SQLALCHEMY_DATABASE_URI'] = get_database_url()
# check that a connection still works before using it, for example the database may have restarted
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {'pool_pre_ping': True}
db.init_app(app)
Migrate(app, db, directory=os.path.join(app.root_path, 'migrations'))

app.secret_key = dotenv_values('.env')['SECRET']
login_manager = LoginManager()
login_manager.init_app(app)

# dates are shown in this time zone, the database stores them independently of any time zone
SITE_TIME_ZONE = ZoneInfo('America/Chicago')

ALLOWED_IMAGE_EXTENSIONS = ['jpg', 'jpeg', 'png', 'webp', 'avif']
# width in pixels of the widest laptop screens (4K)
MAX_IMAGE_WIDTH = 3840
# from 0 to 95, lower means smaller files but worse quality
JPG_QUALITY = 80


class NewUserForm(FlaskForm):
	email = StringField('Email Address', validators=[DataRequired(), Length(min=7)])
	name = StringField('Full Name (First Last)', validators=[DataRequired(), Length(min=3)])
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


class ArticleForm(FlaskForm):
	title = StringField('Title', validators=[DataRequired()])
	author = StringField('Author', validators=[DataRequired()])
	body = TextAreaField('Body', validators=[DataRequired()])
	cover_image = FileField('Cover Image')
	cover_image_alt_text = StringField('Cover Image Alt Text', validators=[DataRequired()])
	cover_image_source = StringField('Cover Image Source', validators=[DataRequired()])
	# not required, it may be possible for an article to not need citations
	citation = TextAreaField('Citation')

	# choices is a function so that newly added tags show up
	article_tags = SelectMultipleField('Select any relevant tags:',
	                                   choices=lambda: [(tag.slug, tag.name) for tag in get_all_tags()])


class TagEditForm(FlaskForm):
	new_tag = StringField('Tag Name', validators=[DataRequired()])


# used in URLs that contain an article id, gives a 404 error if the id is too big for the database
class ArticleIdConverter(IntegerConverter):
	def __init__(self, url_map):
		super().__init__(url_map, max=2 ** 63 - 1)


app.url_map.converters['article_id'] = ArticleIdConverter


# used for sitemap.xml
@dataclass
class SitemapURL:
	loc: str
	lastmod: str


''' helper functions '''


@login_manager.user_loader
def load_user(user_id: str) -> User | None:
	# before the database was added login cookies contained a username instead of an id, those users have to log in again
	if not re.fullmatch(r'[1-9][0-9]{0,17}', user_id):
		return None
	return db.session.get(User, int(user_id))


def get_article_creation_date_str(article: Article) -> str:
	return article.published_at.astimezone(SITE_TIME_ZONE).strftime('%B %d, %Y')


@app.context_processor
def inject_functions():
	return dict(get_article_creation_date_str=get_article_creation_date_str)


def hash_password(password: str) -> str:
	salt = bcrypt.gensalt()
	pw = bcrypt.hashpw(password.encode('utf-8'), salt)
	return pw.decode('utf-8')


# returns the most recent articles first, only includes articles with the given tag if there is one
def get_articles(tag: Tag | None = None, limit: int | None = None) -> List[Article]:
	query = (
		select(Article)
		# load the authors and tags of all articles at once instead of separately for each article
		.options(joinedload(Article.author), selectinload(Article.tags))
		# lists of articles never show the text of the article
		.options(defer(Article.body), defer(Article.citation))
		.order_by(Article.published_at.desc(), Article.id.desc())
		.limit(limit)
	)
	if tag is not None:
		query = query.where(Article.tags.contains(tag))
	return list(db.session.scalars(query))


def get_all_tags() -> List[Tag]:
	return list(db.session.scalars(select(Tag).order_by(Tag.id)))


# makes a new author if there isn't one with this name
def get_or_make_author(name: str) -> Author:
	# remove extra spaces so that they don't make a second author with the same name
	name = ' '.join(name.split())
	db.session.execute(insert(Author).values(name=name).on_conflict_do_nothing())
	return db.session.scalars(select(Author).where(Author.name == name)).one()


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


def hash_signup_code(code: str) -> str:
	# unlike passwords these are long and random, so they don't need a slow hash like bcrypt
	return sha256(code.encode('utf-8')).hexdigest()


''' error pages '''


@app.errorhandler(403)
def forbidden(err):
	return render_template('403.html', current_user=current_user), 403


@app.errorhandler(404)
def page_not_found(err):
	return render_template('404.html', current_user=current_user), 404


# the request contained something the database can't store, for example a null character
@app.errorhandler(DataError)
def bad_request(err):
	print(f'bad_request: {err.orig}')
	return 'Bad request', 400


''' routing functions '''


# files in 'static' folder automatically served
@app.route('/', methods=['GET'])
def index():
	# 2 most recent articles go in big cards at top of home page
	# the 15 articles after that (5 rows of 3 articles) go in small cards on home page
	article_list = get_articles(limit=17)
	articles_big_card = article_list[:2]
	# articles_small_card is a list of lists, where each inner element is a row of Article objects to be displayed
	articles_small_card = [article_list[i:i + 3] for i in range(2, len(article_list), 3)]
	return render_template('index.html', title='Home', articles_big_card=articles_big_card,
	                       articles_small_card=articles_small_card, current_user=current_user)


@app.route('/articles/<article_id:article_id>.html', methods=['GET'])
def articles(article_id: int):
	article = db.get_or_404(Article, article_id)
	return render_template('article.html', title=article.title, article=article, current_user=current_user)


# tagged articles
# includes continents (north america, south america, asia, etc.) and topics (international relations, wildlife, etc.)
@app.route('/tags/<requested_tag>', methods=['GET'])
def tags(requested_tag: str):
	tag = db.session.scalar(select(Tag).where(Tag.slug == requested_tag))
	if tag is None:
		print('error: tag not found')
		return redirect('/')

	tagged_article_list = get_articles(tag=tag)
	tagged_articles = [tagged_article_list[i:i + 3] for i in range(0, len(tagged_article_list), 3)]
	return render_template('tag.html', title=tag.name, tagged_articles=tagged_articles,
	                       current_user=current_user)


@app.route('/edit_tags/', methods=['GET', 'POST'])
def edit_tags():
	if not current_user.is_authenticated:
		abort(403)
	form = TagEditForm()
	if form.validate_on_submit():
		tag_name = form.new_tag.data.strip()
		# only keep characters that are safe in a URL, for example 'War & Peace' becomes 'war_peace'
		slug = re.sub(r'[^a-z0-9]+', '_', tag_name.lower()).strip('_')
		if not slug:
			flash('Tag names must contain at least one letter or number.', 'danger')
		else:
			db.session.add(Tag(slug=slug, name=tag_name))
			try:
				db.session.commit()
				return redirect(url_for('dashboard'))
			except IntegrityError:
				db.session.rollback()
				flash('That tag already exists, please pick a different one.', 'danger')
	# serve form page
	return render_template('edit_tags.html', form=form, current_user=current_user)


@app.route('/directory/', methods=['GET'])
def directory():
	return render_template('directory.html', article_list=get_articles(), current_user=current_user)


@app.route('/edit/<article_id:article_id>.html', methods=['GET', 'POST'])
@app.route('/edit/', methods=['GET', 'POST'])
def edit(article_id: int = None):
	if not current_user.is_authenticated:
		abort(403)
	# None if this is a new article
	article = None if article_id is None else db.get_or_404(Article, article_id)

	# populate form with the existing article (submitted values take priority over the existing ones)
	form = ArticleForm(obj=article)
	if article is not None and not form.is_submitted():
		form.author.data = article.author.name
		form.article_tags.data = [tag.slug for tag in article.tags]

	# these need to be set before the form is validated
	image_allowed = FileAllowed(ALLOWED_IMAGE_EXTENSIONS,
	                            'Please upload one of these file types: ' + ', '.join(ALLOWED_IMAGE_EXTENSIONS))
	if article is None:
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
		author = get_or_make_author(form.author.data)
		selected_tags = list(db.session.scalars(select(Tag).where(Tag.slug.in_(form.article_tags.data))))
		if article is None:
			# get the id before saving the article, since the name of the cover image contains it
			new_id = db.session.scalar(select(func.nextval(literal_column("'articles_id_seq'"))))
			article = Article(id=new_id, cover_image_path=f'/static/article_img/{new_id}.jpg')
			db.session.add(article)

		article.title = form.title.data.strip()
		article.author = author
		article.body = form.body.data
		article.citation = form.citation.data
		article.cover_image_alt_text = form.cover_image_alt_text.data
		article.cover_image_source = form.cover_image_source.data
		article.tags = selected_tags
		article.updated_at = datetime.now(timezone.utc)
		if new_image is not None:
			article.cover_image_path = f'/static/article_img/{article.id}.jpg'
			# make sure the database accepts the article before replacing the image
			db.session.flush()
			with open(article.cover_image_path.lstrip('/'), 'wb') as f:
				f.write(new_image)
		db.session.commit()
		return redirect(url_for('articles', article_id=article.id))
	return render_template('edit.html', form=form, article=article, current_user=current_user)


@app.route('/login/', methods=['GET', 'POST'])
def login():
	form = LoginForm()
	if form.validate_on_submit():
		password = form.password.data
		remember_me = form.remember_me.data

		# user is None if the account doesn't exist
		user = db.session.scalar(select(User).where(func.lower(User.username) == func.lower(form.username.data)))
		if user is None or not bcrypt.checkpw(password.encode('utf-8'), user.password_hash.encode('utf-8')):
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
	unused_code = (SignupCode.code_hash == hash_signup_code(new_user_otp), SignupCode.used_at.is_(None))
	if db.session.scalar(select(SignupCode).where(*unused_code)) is None:
		abort(403)

	form = NewUserForm()
	if form.validate_on_submit():
		user = User(username=form.username.data, name=form.name.data.strip(), email=form.email.data.strip(),
		            password_hash=hash_password(form.password.data))
		db.session.add(user)
		try:
			db.session.flush()
		except IntegrityError:
			db.session.rollback()
			flash('An account with that username or email address already exists.', 'danger')
		else:
			# checks again that the code is unused, in case it was just used in another tab
			claimed = db.session.execute(
				update(SignupCode).where(*unused_code).values(used_at=func.now(), used_by_id=user.id)
			)
			if claimed.rowcount != 1:
				db.session.rollback()
				abort(403)
			db.session.commit()

			# automatically log in user after they create an account
			login_user(user)
			return redirect(url_for('dashboard'))
	return render_template('new_user.html', form=form, otp=new_user_otp, current_user=current_user)


@app.route('/dashboard/', methods=['GET'])
def dashboard():
	if not current_user.is_authenticated:
		abort(403)
	return render_template('dashboard.html', article_list=get_articles(), current_user=current_user)


@app.route('/about_us/', methods=['GET'])
def about_us():
	return render_template('about_us.html', title='About Us')


@app.route('/robots.txt', methods=['GET'])
def robots():
	return send_file('static/txt/robots.txt')


@app.route('/sitemap.xml', methods=['GET'])
def sitemap():
	sitemap_urls = []
	for art in get_articles():
		# for example https://globalreview.web.illinois.edu/articles/123.html
		art_loc = url_for('articles', article_id=art.id, _external=True)
		# formatted as YYYY-MM-DD, for example 2024-12-31
		art_last_mod = art.updated_at.astimezone(SITE_TIME_ZONE).strftime('%Y-%m-%d')
		obj = SitemapURL(loc=art_loc, lastmod=art_last_mod)
		sitemap_urls.append(obj)

	template = render_template('sitemap.html', sitemap_urls=sitemap_urls)
	response = make_response(template)
	response.headers['Content-Type'] = 'application/xml'
	return response


if __name__ == '__main__':
	app.run(host='0.0.0.0', port=5010, debug=False)
