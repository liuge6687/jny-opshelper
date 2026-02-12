from flask import render_template, flash
from flask_login import login_required
from . import bp
from ...utils.docker_client import DockerClientError, list_containers, list_images


@bp.route('/containers')
@login_required
def containers():
    try:
        items = list_containers()
    except DockerClientError as exc:
        flash(str(exc), 'warning')
        items = []
    return render_template('docker/containers.html', items=items)


@bp.route('/images')
@login_required
def images():
    try:
        items = list_images()
    except DockerClientError as exc:
        flash(str(exc), 'warning')
        items = []
    return render_template('docker/images.html', items=items)
