from datetime import datetime
from typing import List

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import BigInteger, CheckConstraint, Column, DateTime, ForeignKey, Index, MetaData, Table, Text, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, registry, relationship


class Base(DeclarativeBase):
	registry = registry(
		# gives every constraint a predictable name, so that migrations can change them later
		metadata=MetaData(naming_convention={
			'ix': 'ix_%(table_name)s_%(column_0_N_name)s',
			'uq': 'uq_%(table_name)s_%(column_0_N_name)s',
			'ck': 'ck_%(table_name)s_%(constraint_name)s',
			'fk': 'fk_%(table_name)s_%(column_0_N_name)s',
			'pk': 'pk_%(table_name)s',
		}),
		# database column type for each python type
		type_annotation_map={int: BigInteger, str: Text, datetime: DateTime(timezone=True)},
	)


# after changing anything in this file, make a migration (see README.md)
db = SQLAlchemy(model_class=Base)


# stores information on people allowed to manage articles
class User(UserMixin, db.Model):
	__tablename__ = 'users'

	id: Mapped[int] = mapped_column(primary_key=True)
	username: Mapped[str]
	name: Mapped[str]
	email: Mapped[str]
	# automatically salted with bcrypt
	password_hash: Mapped[str]
	created_at: Mapped[datetime] = mapped_column(server_default=func.now())


# 'Person' and 'person' count as the same username, same for emails
Index('uq_users_username_lower', func.lower(User.username), unique=True)
Index('uq_users_email_lower', func.lower(User.email), unique=True)


# one-time passcodes which can each be used to make a single account
class SignupCode(db.Model):
	__tablename__ = 'signup_codes'

	id: Mapped[int] = mapped_column(primary_key=True)
	# the code itself is never stored, so someone who can read the database can't use it to make an account
	code_hash: Mapped[str] = mapped_column(unique=True)
	created_at: Mapped[datetime] = mapped_column(server_default=func.now())
	# empty until the code is used
	used_at: Mapped[datetime | None]
	used_by_id: Mapped[int | None] = mapped_column(ForeignKey('users.id', ondelete='SET NULL'), index=True)


# people who write articles, they don't need an account
class Author(db.Model):
	__tablename__ = 'authors'
	__table_args__ = (CheckConstraint("btrim(name) <> ''", name='name_not_blank'),)

	id: Mapped[int] = mapped_column(primary_key=True)
	name: Mapped[str] = mapped_column(unique=True)


# which tags each article has
article_tags = Table(
	'article_tags', Base.metadata,
	Column('article_id', ForeignKey('articles.id', ondelete='CASCADE'), primary_key=True),
	# the primary key already makes it fast to find the tags of an article, this index is for the opposite direction
	Column('tag_id', ForeignKey('tags.id', ondelete='RESTRICT'), primary_key=True, index=True),
)


class Tag(db.Model):
	__tablename__ = 'tags'
	__table_args__ = (CheckConstraint("slug ~ '^[a-z0-9_]+$'", name='slug_format'),)

	id: Mapped[int] = mapped_column(primary_key=True)
	# used in the URL, for example north_america
	slug: Mapped[str] = mapped_column(unique=True)
	# shown to readers, for example North America
	name: Mapped[str]


class Article(db.Model):
	__tablename__ = 'articles'
	__table_args__ = (CheckConstraint("btrim(title) <> ''", name='title_not_blank'),)

	# visible in URL
	id: Mapped[int] = mapped_column(primary_key=True)
	title: Mapped[str]
	author_id: Mapped[int] = mapped_column(ForeignKey('authors.id', ondelete='RESTRICT'), index=True)
	# content of the article formatted with html tags
	body: Mapped[str]
	# citation at bottom of page formatted with html tags, empty if the article has none
	citation: Mapped[str] = mapped_column(server_default='')
	# the image itself is in the static folder, for example /static/article_img/123.jpg
	cover_image_path: Mapped[str]
	# alt text for image for screen readers
	cover_image_alt_text: Mapped[str]
	# link or credit under image
	cover_image_source: Mapped[str]
	published_at: Mapped[datetime] = mapped_column(server_default=func.now())
	updated_at: Mapped[datetime] = mapped_column(server_default=func.now())

	author: Mapped[Author] = relationship()
	tags: Mapped[List[Tag]] = relationship(secondary=article_tags, order_by=Tag.id)


# every list of articles is sorted by newest first, id is only there to break ties
Index('ix_articles_newest_first', Article.published_at.desc(), Article.id.desc())
