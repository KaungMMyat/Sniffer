import flet as ft

from capture.packet_details import decode_packet_details, plain_text
from ui import theme


def _node_control(node):
    text = f"{node.label}: {node.value}" if node.value else node.label
    label = ft.Text(text, size=11, color=theme.TEXT,
                    selectable=not node.children, no_wrap=False)
    if not node.children:
        return ft.Container(content=label, padding=ft.Padding.only(left=8, top=2, bottom=2))
    return ft.ExpansionTile(
        title=label,
        controls=[_node_control(child) for child in node.children],
        affinity=ft.TileAffinity.LEADING,
        expanded=False,
        maintain_state=True,
        min_tile_height=30,
        visual_density=ft.VisualDensity.COMPACT,
        tile_padding=ft.Padding.symmetric(horizontal=2),
        controls_padding=ft.Padding.only(left=12, bottom=4),
        expanded_cross_axis_alignment=ft.CrossAxisAlignment.STRETCH,
        icon_color=theme.ACCENT,
        collapsed_icon_color=theme.MUTED,
    )


def _format_endpoint(address, port):
    address = address or "unknown"
    return f"{address}:{port}" if port else address


def render_packet_details(details, packet_info, stream_summary=None,
                          follow_enabled=False):
    if packet_info is None:
        details["title"].value = "No packet selected"
        details["subtitle"].value = ""
        details["empty"].visible = True
        details["content"].visible = False
        details["content"].controls = []
        details["sections"] = []
        details["stream_text"].value = ""
        details["stream_status"].visible = False
        details["follow"].disabled = True
        return
    sections = decode_packet_details(packet_info)
    protocol = getattr(packet_info, "app_protocol", "") or getattr(packet_info, "protocol", "")
    details["title"].value = plain_text(f"Packet #{packet_info.number} · {protocol}")
    details["subtitle"].value = plain_text(
        f"{getattr(packet_info, 'time', '')} · "
        f"{_format_endpoint(packet_info.source, packet_info.src_port)} → "
        f"{_format_endpoint(packet_info.destination, packet_info.dst_port)} · "
        f"{packet_info.length:,} bytes"
    )
    details["empty"].visible = False
    details["content"].visible = True
    details["content"].controls = [_node_control(section) for section in sections]
    details["sections"] = sections

    if stream_summary is None:
        stream = getattr(packet_info, "tcp_stream", None)
        if stream is not None:
            stream_summary = f"TCP stream {stream} · reassembly state unavailable"
    if stream_summary:
        details["stream_text"].value = plain_text(stream_summary)
        details["stream_status"].visible = True
    else:
        details["stream_text"].value = ""
        details["stream_status"].visible = False
    details["follow"].disabled = not follow_enabled


def create_packet_details():
    title = ft.Text("No packet selected", size=14, weight=ft.FontWeight.W_600,
                    color=theme.TEXT, selectable=True)
    subtitle = ft.Text("", size=11, color=theme.MUTED, selectable=True,
                       no_wrap=False)
    follow = ft.TextButton(
        "Follow TCP stream",
        icon=ft.Icons.PLAY_ARROW_ROUNDED,
        disabled=True,
        tooltip="Reassemble and inspect the selected TCP stream",
        style=ft.ButtonStyle(
            padding=ft.Padding.symmetric(horizontal=8),
            shape=ft.RoundedRectangleBorder(radius=6),
        ),
    )
    stream_text = ft.Text("", size=11, color=theme.TEXT, selectable=True,
                          no_wrap=False)
    stream_status = ft.Container(
        visible=False,
        bgcolor=ft.Colors.with_opacity(0.08, theme.ACCENT),
        border=ft.Border(left=ft.BorderSide(3, theme.ACCENT),
                         bottom=ft.BorderSide(1, theme.BORDER)),
        border_radius=4,
        padding=ft.Padding(8, 5, 8, 5),
        content=stream_text,
    )
    empty = ft.Text("Select a row above to inspect its details.",
                    size=12, color=theme.MUTED)
    content = ft.Column(
        visible=False,
        spacing=0,
        expand=True,
        scroll=ft.ScrollMode.AUTO,
        horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        controls=[],
    )
    view = ft.Container(
        # Shares the bottom row equally with the security panel.
        expand=1,
        bgcolor=theme.GLASS_SURFACE,
        blur=10,
        border=ft.Border.all(1, theme.GLASS_BORDER),
        border_radius=10,
        padding=10,
        shadow=ft.BoxShadow(
            blur_radius=18,
            color="#1A163655",
            offset=ft.Offset(0, 5),
        ),
        content=ft.Column(
            spacing=7,
            expand=True,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            controls=[
                ft.Row(
                    spacing=6,
                    vertical_alignment=ft.CrossAxisAlignment.START,
                    controls=[
                        ft.Column(expand=True, spacing=1,
                                  controls=[title, subtitle]),
                        follow,
                    ],
                ),
                stream_status,
                empty,
                content,
            ],
        ),
    )
    return {"view": view, "title": title, "subtitle": subtitle,
            "follow": follow, "stream_status": stream_status,
            "stream_text": stream_text, "empty": empty,
            "content": content, "sections": []}
