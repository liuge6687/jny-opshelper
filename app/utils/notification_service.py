import json
from typing import List, Optional
from urllib import error, request

from flask import current_app

from ..extensions import db
from ..models import NotificationChannel, NotificationLog


class NotificationService:
    DEFAULT_EVENTS = ['firing', 'acknowledged', 'resolved']

    @classmethod
    def list_channels(cls, enabled_only: bool = False) -> List[NotificationChannel]:
        query = NotificationChannel.query.order_by(NotificationChannel.name.asc())
        if enabled_only:
            query = query.filter_by(enabled=True)
        return query.all()

    @classmethod
    def get_available_events(cls):
        return list(cls.DEFAULT_EVENTS)

    @classmethod
    def notify_alert_event(cls, alert, event_type: str) -> None:
        channels = cls._match_channels(alert, event_type)
        if not channels:
            return

        for channel in channels:
            cls._send_to_channel(channel, alert=alert, event_type=event_type)

    @classmethod
    def send_test_message(cls, channel_id: int) -> bool:
        channel = db.session.get(NotificationChannel, channel_id)
        if channel is None or not channel.enabled:
            return False
        return cls._send_to_channel(channel, alert=None, event_type='test')

    @classmethod
    def _match_channels(cls, alert, event_type: str) -> List[NotificationChannel]:
        enabled_channels = cls.list_channels(enabled_only=True)
        if not enabled_channels:
            return []

        rule_channels = set()
        rule = getattr(alert, 'rule', None)
        if rule and rule.notify_channels:
            rule_channels = {str(item).strip() for item in rule.notify_channels if str(item).strip()}

        matched = []
        for channel in enabled_channels:
            if not channel.supports_event(event_type):
                continue
            if rule_channels and str(channel.id) not in rule_channels and channel.name not in rule_channels:
                continue
            matched.append(channel)
        return matched

    @classmethod
    def _send_to_channel(cls, channel: NotificationChannel, alert, event_type: str) -> bool:
        payload = cls._build_payload(channel, alert=alert, event_type=event_type)
        if channel.channel_type == 'wecom_webhook':
            return cls._post_wecom_webhook(channel, payload=payload, alert=alert, event_type=event_type)
        return cls._log_result(
            channel=channel,
            alert=alert,
            event_type=event_type,
            status='failed',
            request_payload=payload,
            error_message=f'Unsupported channel type: {channel.channel_type}',
        )

    @classmethod
    def _build_payload(cls, channel: NotificationChannel, alert, event_type: str):
        if alert is None:
            content = [
                '【监控测试】',
                f'渠道: {channel.name}',
                f'类型: {channel.channel_type}',
                '状态: 测试消息发送成功',
            ]
        else:
            content = [
                f'【告警{cls._event_label(event_type)}】 {alert.title}',
                f'级别: {alert.level}',
                f'目标: {alert.target or "-"}',
                f'命名空间: {alert.namespace or "-"}',
                f'状态: {alert.status}',
            ]
            if alert.metric_value is not None:
                content.append(f'指标值: {alert.metric_value}')
            if alert.message:
                content.append(f'详情: {alert.message}')

        if channel.keyword:
            content.insert(0, channel.keyword)

        return {
            'msgtype': 'text',
            'text': {
                'content': '\n'.join(content),
                'mentioned_mobile_list': list(channel.mention_mobile_list or []),
            },
        }

    @classmethod
    def _post_wecom_webhook(cls, channel: NotificationChannel, payload, alert, event_type: str) -> bool:
        try:
            webhook_url = channel.webhook_url
        except ValueError as exc:
            return cls._log_result(
                channel=channel,
                alert=alert,
                event_type=event_type,
                status='failed',
                request_payload=payload,
                error_message=str(exc),
            )
        if not webhook_url:
            return cls._log_result(
                channel=channel,
                alert=alert,
                event_type=event_type,
                status='failed',
                request_payload=payload,
                error_message='Webhook URL is empty.',
            )

        body = json.dumps(payload).encode('utf-8')
        req = request.Request(
            webhook_url,
            data=body,
            headers={'Content-Type': 'application/json'},
            method='POST',
        )

        timeout = int(current_app.config.get('WECOM_REQUEST_TIMEOUT', 5))
        try:
            with request.urlopen(req, timeout=timeout) as resp:
                response_code = getattr(resp, 'status', None) or resp.getcode()
                response_body = resp.read().decode('utf-8', errors='replace')
        except error.HTTPError as exc:
            response_body = exc.read().decode('utf-8', errors='replace')
            return cls._log_result(
                channel=channel,
                alert=alert,
                event_type=event_type,
                status='failed',
                request_payload=payload,
                response_code=exc.code,
                response_body=response_body,
                error_message=f'HTTPError: {exc.code}',
            )
        except Exception as exc:
            return cls._log_result(
                channel=channel,
                alert=alert,
                event_type=event_type,
                status='failed',
                request_payload=payload,
                error_message=str(exc),
            )

        ok = '"errcode":0' in response_body.replace(' ', '')
        return cls._log_result(
            channel=channel,
            alert=alert,
            event_type=event_type,
            status='success' if ok else 'failed',
            request_payload=payload,
            response_code=response_code,
            response_body=response_body,
            error_message='' if ok else 'Unexpected WeCom response',
        )

    @classmethod
    def _log_result(
        cls,
        channel: NotificationChannel,
        alert,
        event_type: str,
        status: str,
        request_payload,
        response_code: Optional[int] = None,
        response_body: str = '',
        error_message: str = '',
    ) -> bool:
        row = NotificationLog(
            channel_id=channel.id,
            alert_id=getattr(alert, 'id', None),
            event_type=event_type,
            status=status,
            request_payload=request_payload or {},
            response_code=response_code,
            response_body=response_body[:4000] if response_body else '',
            error_message=error_message[:4000] if error_message else '',
        )
        db.session.add(row)
        db.session.commit()
        return status == 'success'

    @staticmethod
    def _event_label(event_type: str) -> str:
        return {
            'firing': '触发',
            'acknowledged': '确认',
            'resolved': '恢复',
            'test': '测试',
        }.get(event_type, event_type)
