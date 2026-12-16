import socket

import psutil


def _address(value):
    if not value:
        return None
    return {
        "ip": value.ip,
        "port": value.port,
    }


def connection_key(connection):
    local = connection.get("localAddress") or {}
    remote = connection.get("remoteAddress") or {}
    return (
        connection.get("protocol"),
        local.get("ip"),
        local.get("port"),
        remote.get("ip"),
        remote.get("port"),
        connection.get("processId"),
    )


def collect(limit=200):
    connections = []
    available = True
    try:
        active = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError, NotImplementedError):
        active = []
        available = False

    for connection in active:
        try:
            local = _address(connection.laddr)
            remote = _address(connection.raddr)
            status = connection.status or "NONE"
            connections.append({
                "protocol": "TCP" if connection.type == socket.SOCK_STREAM else "UDP",
                "localAddress": local,
                "remoteAddress": remote,
                "status": status,
                "isListening": status == psutil.CONN_LISTEN,
                "processId": connection.pid,
            })
        except (AttributeError, OSError):
            continue

    connections.sort(key=lambda item: (
        item["protocol"],
        (item["localAddress"] or {}).get("ip", ""),
        (item["localAddress"] or {}).get("port", 0),
        (item["remoteAddress"] or {}).get("ip", ""),
        (item["remoteAddress"] or {}).get("port", 0),
        item["processId"] or 0,
    ))
    try:
        traffic = psutil.net_io_counters()
    except (OSError, NotImplementedError):
        traffic = None
    return {
        "available": available,
        "connections": connections[:max(1, int(limit))],
        "connectionCount": len(connections),
        "bytesSent": traffic.bytes_sent if traffic else None,
        "bytesRecv": traffic.bytes_recv if traffic else None,
    }
