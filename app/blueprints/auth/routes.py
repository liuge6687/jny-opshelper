from datetime import datetime, timezone

from flask import flash, redirect, render_template, request, url_for
from flask_login import login_required, login_user, logout_user

from . import bp
from ...extensions import db
from ...models import User
from ...utils.security import hash_password, verify_password


@bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        user = User.query.filter_by(username=username).first()
        if not user or not verify_password(password, user.password_hash):
            flash('Invalid username or password', 'danger')
            return render_template('auth/login.html')

        if not user.is_active:
            flash('User is disabled', 'danger')
            return render_template('auth/login.html')

        user.last_login = datetime.now(timezone.utc)
        db.session.commit()
        login_user(user)
        return redirect(url_for('dashboard.index'))

    return render_template('auth/login.html')


@bp.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash('Username and password required', 'warning')
            return render_template('auth/register.html')

        if User.query.filter_by(username=username).first():
            flash('Username already exists', 'warning')
            return render_template('auth/register.html')

        is_first_user = User.query.count() == 0
        user = User(
            username=username,
            password_hash=hash_password(password),
            is_active=True,
        )
        user.role = 'admin' if is_first_user else 'viewer'
        user.resolve_pending_role()

        db.session.add(user)
        db.session.commit()

        flash('Registration complete. Please login.', 'success')
        return redirect(url_for('auth.login'))

    return render_template('auth/register.html')


@bp.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('auth.login'))
