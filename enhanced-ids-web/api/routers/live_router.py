"""Live capture, replay mode, interface listing, and WebSocket /ws/live endpoints."""

from __future__ import annotations

from typing import Literal, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status

from ..auth import decode_token, get_current_user, require_admin
from ..schemas import (
    FlowShapResponse,
    LiveInterfacesResponse,
    LiveStartRequest,
    LiveStatusResponse,
    NetworkInterfaceItem,
    ReplaySourceItem,
    UserInfo,
)
from ..services.live_manager import (
    LiveCaptureManager,
    check_live_capture_capability,
    discover_replay_sources,
    list_network_interfaces,
)

router = APIRouter(tags=["live"])


def _manager(request: Request) -> LiveCaptureManager:
    return request.app.state.live_manager


@router.get("/api/live/interfaces", response_model=LiveInterfacesResponse)
async def get_live_interfaces(
    _user: UserInfo = Depends(get_current_user),
) -> LiveInterfacesResponse:
    ifaces = [NetworkInterfaceItem(**item) for item in list_network_interfaces()]
    can_cap, priv_note = check_live_capture_capability()
    replay_sources = [
        ReplaySourceItem(
            id=s["id"],
            label=s["label"],
            source_type=cast(Literal["csv", "pcap"], s["source_type"]),
        )
        for s in discover_replay_sources()
    ]
    return LiveInterfacesResponse(
        interfaces=ifaces,
        can_capture_live=can_cap,
        privilege_note=priv_note,
        replay_sources=replay_sources,
    )


@router.post("/api/live/start", response_model=LiveStatusResponse)
async def start_live_or_replay(
    body: LiveStartRequest,
    request: Request,
    _admin: UserInfo = Depends(require_admin),
) -> LiveStatusResponse:
    mgr = _manager(request)
    try:
        status_dict = await mgr.start(
            mode=body.mode,
            interface=body.interface,
            replay_source=body.replay_source,
            rate_fps=body.rate_fps,
            loop=body.loop,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    return LiveStatusResponse(**status_dict)


@router.post("/api/live/stop", response_model=LiveStatusResponse)
async def stop_live_or_replay(
    request: Request,
    _admin: UserInfo = Depends(require_admin),
) -> LiveStatusResponse:
    status_dict = await _manager(request).stop()
    return LiveStatusResponse(**status_dict)


@router.get("/api/live/status", response_model=LiveStatusResponse)
async def get_live_status(
    request: Request,
    _user: UserInfo = Depends(get_current_user),
) -> LiveStatusResponse:
    return LiveStatusResponse(**_manager(request).get_status())


@router.post("/api/live/flows/{event_id}/shap", response_model=FlowShapResponse)
async def explain_live_flow_shap(
    event_id: str,
    request: Request,
    _user: UserInfo = Depends(get_current_user),
) -> FlowShapResponse:
    """Compute on-demand KernelSHAP feature breakdown for a buffered live/replay flow."""
    try:
        payload = await _manager(request).explain_live_flow_shap(event_id)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    return FlowShapResponse(**payload)


@router.websocket("/ws/live")
async def ws_live_stream(
    websocket: WebSocket,
    token: str | None = Query(default=None),
) -> None:
    raw_token = token
    if not raw_token:
        auth_hdr = websocket.headers.get("authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            raw_token = auth_hdr[7:].strip()

    if not raw_token:
        await websocket.close(code=1008)
        return

    try:
        decode_token(raw_token, websocket.app.state.settings)
    except HTTPException:
        await websocket.close(code=1008)
        return

    mgr: LiveCaptureManager = websocket.app.state.live_manager
    await websocket.accept()
    mgr.add_ws(websocket)
    try:
        await websocket.send_json({"type": "status", "data": mgr.get_status()})
        while True:
            # Keep connection alive; ignore client ping/noop frames
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        mgr.remove_ws(websocket)

