import argparse
import sys
import os
import datetime
from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker

# Database Setup
Base = declarative_base()
DB_FILE = 'vpn_users.db'

import hashlib

class User(Base):
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False) # New
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    revoked_at = Column(DateTime, nullable=True)

class Admin(Base):
    __tablename__ = 'admins'
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)

engine = create_engine(f'sqlite:///{DB_FILE}')
Base.metadata.create_all(engine)
Session = sessionmaker(bind=engine)

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def create_default_admin():
    session = Session()
    if not session.query(Admin).filter_by(username='admin').first():
        print("Creating default admin...")
        admin = Admin(username='admin', password_hash=hash_password('admin12345'))
        session.add(admin)
        session.commit()
    session.close()

def check_admin(username, password):
    session = Session()
    admin = session.query(Admin).filter_by(username=username).first()
    session.close()
    if admin and admin.password_hash == hash_password(password):
        return True
    return False

def reset_admin_password(new_password):
    session = Session()
    admin = session.query(Admin).filter_by(username='admin').first()
    if admin:
        admin.password_hash = hash_password(new_password)
        session.commit()
        print("Admin password reset successfully.")
    session.close()

# Initialize Admin
create_default_admin()

def add_user(username, password):
    session = Session()
    if session.query(User).filter_by(username=username).first():
        print(f"Error: User '{username}' already exists.")
        return

    new_user = User(username=username, password_hash=hash_password(password))
    session.add(new_user)
    session.commit()
    print(f"User '{username}' created in database.")

def verify_user(username, password):
    session = Session()
    user = session.query(User).filter_by(username=username).first()
    session.close()
    
    if user and user.is_active:
        if user.password_hash == hash_password(password):
            return True
    return False

def revoke_user(username):
    session = Session()
    user = session.query(User).filter_by(username=username).first()
    if not user:
        print(f"Error: User '{username}' not found.")
        return

    user.is_active = False
    user.revoked_at = datetime.datetime.utcnow()
    session.commit()
    print(f"User '{username}' revoked.")
    print("TODO: Add to CRL (Certificate Revocation List)")

def list_users():
    session = Session()
    users = session.query(User).all()
    print(f"{'ID':<5} {'USERNAME':<20} {'STATUS':<10} {'CREATED':<20}")
    print("-" * 60)
    for u in users:
        status = "ACTIVE" if u.is_active else "REVOKED"
        print(f"{u.id:<5} {u.username:<20} {status:<10} {u.created_at}")

def main():
    parser = argparse.ArgumentParser(description="Enterprise VPN User Manager")
    subparsers = parser.add_subparsers(dest='command', help='Command to run')

    # Add Command
    add_parser = subparsers.add_parser('add', help='Add a new VPN user')
    add_parser.add_argument('username', help='Username for the new client')
    add_parser.add_argument('password', help='Password for the new client')

    # Revoke Command
    revoke_parser = subparsers.add_parser('revoke', help='Revoke a VPN user')
    revoke_parser.add_argument('username', help='Username to revoke')

    # List Command
    subparsers.add_parser('list', help='List all users')

    args = parser.parse_args()

    if args.command == 'add':
        add_user(args.username, args.password)
    elif args.command == 'revoke':
        revoke_user(args.username)
    elif args.command == 'list':
        list_users()
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
