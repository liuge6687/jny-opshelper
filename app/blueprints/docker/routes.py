from flask import render_template, flash, redirect, url_for, request
from flask_login import login_required, current_user
from . import bp
from ...utils.docker_client import DockerClientError, list_containers, list_images
from ...utils.docker_client import start_container, stop_container, restart_container
from ...utils.audit import log_action
from ...utils.security import role_required


@bp.route('/containers')
@login_required
def containers():
    try:
        items = list_containers()
    except DockerClientError as exc:
        flash(str(exc), 'warning')
        items = []
    return render_template('docker/containers.html', items=items)


@bp.route('/containers/start/<container_id>')
@login_required
@role_required('admin', 'operator')
def start_container_action(container_id):
    try:
        start_container(container_id)
        log_action(current_user.id, 'docker_start', container_id, 'success')
        flash(f'容器 {container_id} 已启动', 'success')
    except DockerClientError as exc:
        log_action(current_user.id, 'docker_start', container_id, 'failed', str(exc))
        flash(f'启动容器失败: {exc}', 'danger')
    return redirect(url_for('docker.containers'))


@bp.route('/containers/stop/<container_id>')
@login_required
@role_required('admin', 'operator')
def stop_container_action(container_id):
    try:
        stop_container(container_id)
        log_action(current_user.id, 'docker_stop', container_id, 'success')
        flash(f'容器 {container_id} 已停止', 'success')
    except DockerClientError as exc:
        log_action(current_user.id, 'docker_stop', container_id, 'failed', str(exc))
        flash(f'停止容器失败: {exc}', 'danger')
    return redirect(url_for('docker.containers'))


@bp.route('/containers/restart/<container_id>')
@login_required
@role_required('admin', 'operator')
def restart_container_action(container_id):
    try:
        restart_container(container_id)
        log_action(current_user.id, 'docker_restart', container_id, 'success')
        flash(f'容器 {container_id} 已重启', 'success')
    except DockerClientError as exc:
        log_action(current_user.id, 'docker_restart', container_id, 'failed', str(exc))
        flash(f'重启容器失败: {exc}', 'danger')
    return redirect(url_for('docker.containers'))


@bp.route('/images')
@login_required
def images():
    try:
        items = list_images()
    except DockerClientError as exc:
        flash(str(exc), 'warning')
        items = []
    return render_template('docker/images.html', items=items)
