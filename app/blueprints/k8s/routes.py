from flask import current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from . import bp
from ...utils.k8s_client import (
    K8sClientError,
    create_configmap,
    create_pod,
    create_service,
    delete_configmap,
    delete_pod,
    delete_service,
    list_configmaps,
    list_ingresses,
    list_namespaces,
    list_nodes,
    list_pods,
    list_services,
    update_configmap,
    update_pod_image,
    update_service,
)
from ...utils.k8s_security import K8sSecurityService
from ...utils.security import role_required


def _default_ns():
    return current_app.config.get('K8S_DEFAULT_NAMESPACE', 'default')


def _clean_namespace(value):
    ns = (value or '').strip()
    return ns or _default_ns()


def _parse_kv_lines(raw, field_name):
    result = {}
    entries = []
    for line in (raw or '').splitlines():
        parts = [p.strip() for p in line.split(',') if p.strip()]
        entries.extend(parts if parts else [line.strip()])

    for idx, item in enumerate([e for e in entries if e], start=1):
        if '=' not in item:
            raise ValueError(f'{field_name} line {idx} is invalid, expected key=value.')
        key, val = item.split('=', 1)
        key = key.strip()
        if not key:
            raise ValueError(f'{field_name} line {idx} has an empty key.')
        result[key] = val.strip()
    return result


def _load_items(loader, *args):
    try:
        return loader(*args)
    except K8sClientError as exc:
        flash(str(exc), 'warning')
        return []


def _namespace_context(selected_ns):
    namespaces = _load_items(list_namespaces)
    if not namespaces:
        return [selected_ns]
    if selected_ns not in namespaces:
        return [selected_ns] + namespaces
    return namespaces


def _guides(*keys):
    result = []
    for key in keys:
        guide = K8sSecurityService.get_operation_guide(key)
        if guide:
            result.append(guide)
    return result


def _check_risk_or_redirect(action, ns, target, redirect_endpoint):
    risk = K8sSecurityService.check_operation_risk(
        action=action,
        target=target,
        namespace=ns,
        user_role=getattr(current_user, 'role', ''),
    )

    if not risk['can_execute']:
        flash(risk.get('message') or 'Operation blocked by role policy.', 'danger')
        return redirect(url_for(redirect_endpoint, ns=ns))

    if risk.get('warning'):
        flash(f"Risk warning: {risk['warning']}", 'warning')

    if risk.get('confirmation_required') and request.form.get('risk_ack') != 'yes':
        flash('High-risk operation requires explicit confirmation.', 'warning')
        return redirect(url_for(redirect_endpoint, ns=ns))

    return None


@bp.route('/nodes')
@login_required
def nodes():
    items = _load_items(list_nodes)
    return render_template('k8s/nodes.html', items=items)


@bp.route('/pods')
@login_required
def pods():
    ns = _clean_namespace(request.args.get('ns', _default_ns()))
    items = _load_items(list_pods, ns)
    return render_template(
        'k8s/pods.html',
        items=items,
        ns=ns,
        namespaces=_namespace_context(ns),
        guides=_guides('get_pod', 'describe_pod', 'logs', 'apply'),
    )


@bp.route('/pods/create', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def create_pod_action():
    ns = _clean_namespace(request.form.get('ns'))
    name = (request.form.get('name') or '').strip()
    image = (request.form.get('image') or '').strip()

    if not name or not image:
        flash('Pod name and image are required.', 'warning')
        return redirect(url_for('k8s.pods', ns=ns))

    try:
        labels = _parse_kv_lines(request.form.get('labels', ''), 'Labels')
        create_pod(ns, name, image, labels)
        flash(f'Pod {name} created.', 'success')
    except (K8sClientError, ValueError) as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('k8s.pods', ns=ns))


@bp.route('/pods/update', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def update_pod_action():
    ns = _clean_namespace(request.form.get('ns'))
    name = (request.form.get('name') or '').strip()
    image = (request.form.get('image') or '').strip()

    if not name or not image:
        flash('Pod name and image are required.', 'warning')
        return redirect(url_for('k8s.pods', ns=ns))

    try:
        update_pod_image(ns, name, image)
        flash(f'Pod {name} updated.', 'success')
    except K8sClientError as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('k8s.pods', ns=ns))


@bp.route('/pods/delete', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def delete_pod_action():
    ns = _clean_namespace(request.form.get('ns'))
    name = (request.form.get('name') or '').strip()
    if not name:
        flash('Pod name is required.', 'warning')
        return redirect(url_for('k8s.pods', ns=ns))

    risk_response = _check_risk_or_redirect('delete_pod', ns, name, 'k8s.pods')
    if risk_response:
        return risk_response

    try:
        delete_pod(ns, name)
        flash(f'Pod {name} deleted.', 'success')
    except K8sClientError as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('k8s.pods', ns=ns))


@bp.route('/services')
@login_required
def services():
    ns = _clean_namespace(request.args.get('ns', _default_ns()))
    items = _load_items(list_services, ns)
    return render_template(
        'k8s/services.html',
        items=items,
        ns=ns,
        namespaces=_namespace_context(ns),
        guides=_guides('apply', 'scale'),
    )


@bp.route('/services/create', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def create_service_action():
    ns = _clean_namespace(request.form.get('ns'))
    name = (request.form.get('name') or '').strip()
    service_type = (request.form.get('service_type') or 'ClusterIP').strip() or 'ClusterIP'

    try:
        port = int(request.form.get('port', '80'))
        target_port_raw = (request.form.get('target_port') or '80').strip()
        target_port = int(target_port_raw) if target_port_raw.isdigit() else target_port_raw
    except ValueError:
        flash('Port values must be numbers.', 'warning')
        return redirect(url_for('k8s.services', ns=ns))

    if not name:
        flash('Service name is required.', 'warning')
        return redirect(url_for('k8s.services', ns=ns))

    try:
        selector = _parse_kv_lines(request.form.get('selector', ''), 'Selector')
        create_service(ns, name, selector, port, target_port, service_type)
        flash(f'Service {name} created.', 'success')
    except (K8sClientError, ValueError) as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('k8s.services', ns=ns))


@bp.route('/services/update', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def update_service_action():
    ns = _clean_namespace(request.form.get('ns'))
    name = (request.form.get('name') or '').strip()
    service_type = (request.form.get('service_type') or 'ClusterIP').strip() or 'ClusterIP'

    try:
        port = int(request.form.get('port', '80'))
        target_port_raw = (request.form.get('target_port') or '80').strip()
        target_port = int(target_port_raw) if target_port_raw.isdigit() else target_port_raw
    except ValueError:
        flash('Port values must be numbers.', 'warning')
        return redirect(url_for('k8s.services', ns=ns))

    if not name:
        flash('Service name is required.', 'warning')
        return redirect(url_for('k8s.services', ns=ns))

    try:
        selector = _parse_kv_lines(request.form.get('selector', ''), 'Selector')
        update_service(ns, name, selector, port, target_port, service_type)
        flash(f'Service {name} updated.', 'success')
    except (K8sClientError, ValueError) as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('k8s.services', ns=ns))


@bp.route('/services/delete', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def delete_service_action():
    ns = _clean_namespace(request.form.get('ns'))
    name = (request.form.get('name') or '').strip()
    if not name:
        flash('Service name is required.', 'warning')
        return redirect(url_for('k8s.services', ns=ns))

    risk_response = _check_risk_or_redirect('delete_service', ns, name, 'k8s.services')
    if risk_response:
        return risk_response

    try:
        delete_service(ns, name)
        flash(f'Service {name} deleted.', 'success')
    except K8sClientError as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('k8s.services', ns=ns))


@bp.route('/configmaps')
@login_required
def configmaps():
    ns = _clean_namespace(request.args.get('ns', _default_ns()))
    items = _load_items(list_configmaps, ns)
    return render_template(
        'k8s/configmaps.html',
        items=items,
        ns=ns,
        namespaces=_namespace_context(ns),
        guides=_guides('apply'),
    )


@bp.route('/configmaps/create', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def create_configmap_action():
    ns = _clean_namespace(request.form.get('ns'))
    name = (request.form.get('name') or '').strip()
    if not name:
        flash('ConfigMap name is required.', 'warning')
        return redirect(url_for('k8s.configmaps', ns=ns))

    try:
        data = _parse_kv_lines(request.form.get('data', ''), 'ConfigMap data')
        create_configmap(ns, name, data)
        flash(f'ConfigMap {name} created.', 'success')
    except (K8sClientError, ValueError) as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('k8s.configmaps', ns=ns))


@bp.route('/configmaps/update', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def update_configmap_action():
    ns = _clean_namespace(request.form.get('ns'))
    name = (request.form.get('name') or '').strip()
    if not name:
        flash('ConfigMap name is required.', 'warning')
        return redirect(url_for('k8s.configmaps', ns=ns))

    try:
        data = _parse_kv_lines(request.form.get('data', ''), 'ConfigMap data')
        update_configmap(ns, name, data)
        flash(f'ConfigMap {name} updated.', 'success')
    except (K8sClientError, ValueError) as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('k8s.configmaps', ns=ns))


@bp.route('/configmaps/delete', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def delete_configmap_action():
    ns = _clean_namespace(request.form.get('ns'))
    name = (request.form.get('name') or '').strip()
    if not name:
        flash('ConfigMap name is required.', 'warning')
        return redirect(url_for('k8s.configmaps', ns=ns))

    risk_response = _check_risk_or_redirect('delete_configmap', ns, name, 'k8s.configmaps')
    if risk_response:
        return risk_response

    try:
        delete_configmap(ns, name)
        flash(f'ConfigMap {name} deleted.', 'success')
    except K8sClientError as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('k8s.configmaps', ns=ns))


@bp.route('/ingresses')
@login_required
def ingresses():
    ns = _clean_namespace(request.args.get('ns', _default_ns()))
    items = _load_items(list_ingresses, ns)
    return render_template(
        'k8s/ingresses.html',
        items=items,
        ns=ns,
        namespaces=_namespace_context(ns),
        guides=_guides('apply'),
    )
