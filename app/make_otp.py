import secrets

from app import app, hash_signup_code
from models import SignupCode, db


# makes one-time passcode which can be used to make a single account
# the code is only shown once, since the database stores a hash of it
def make_otp() -> str:
	new_otp = secrets.token_urlsafe(16)
	db.session.add(SignupCode(code_hash=hash_signup_code(new_otp)))
	db.session.commit()
	return new_otp


if __name__ == '__main__':
	with app.app_context():
		print(make_otp())
