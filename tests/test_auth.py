from app.models import User


def test_app_creation(app):
    assert app is not None


def test_register(client):
    response = client.post(
        '/auth/register',
        data={'username': 'testuser', 'password': 'password123'},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b'Registration complete. Please login.' in response.data

    response = client.post(
        '/auth/register',
        data={'username': 'testuser', 'password': 'password123'},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b'Username already exists' in response.data

    response = client.post(
        '/auth/register',
        data={'username': '', 'password': 'password123'},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b'Username and password required' in response.data

    response = client.post(
        '/auth/register',
        data={'username': 'newuser', 'password': ''},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b'Username and password required' in response.data


def test_first_registered_user_is_admin(client, app):
    client.post(
        '/auth/register',
        data={'username': 'firstuser', 'password': 'password123'},
        follow_redirects=True,
    )

    with app.app_context():
        user = User.query.filter_by(username='firstuser').first()
        assert user is not None
        assert user.role == 'admin'


def test_login(client):
    client.post('/auth/register', data={'username': 'testuser', 'password': 'password123'})

    response = client.post(
        '/auth/login',
        data={'username': 'testuser', 'password': 'password123'},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b'id="dashboard-overview"' in response.data

    response = client.post(
        '/auth/login',
        data={'username': 'invaliduser', 'password': 'password123'},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b'Invalid username or password' in response.data

    response = client.post(
        '/auth/login',
        data={'username': 'testuser', 'password': 'invalidpassword'},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b'Invalid username or password' in response.data


def test_logout(client):
    client.post('/auth/register', data={'username': 'testuser', 'password': 'password123'})
    client.post('/auth/login', data={'username': 'testuser', 'password': 'password123'})

    response = client.get('/auth/logout', follow_redirects=True)
    assert response.status_code == 200
    assert b'name="username"' in response.data
    assert b'name="password"' in response.data
