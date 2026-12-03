'''Module downloads used by the CLI.'''
from fastapi import APIRouter
from fastapi.responses import StreamingResponse

from storage import latest_version, zip_version

router = APIRouter()


def zip_response(module_name: str, version: str) -> StreamingResponse:
    stream = zip_version(module_name, version)
    return StreamingResponse(stream, media_type="application/zip", headers={
        "Content-Disposition": f"attachment; filename={module_name}_{version}.zip"
    })


@router.get("/files/{module_name}")
async def serve_latest_version(module_name: str):
    return zip_response(module_name, latest_version(module_name))


@router.get("/files/{module_name}/{version}")
async def serve_specified_version(module_name: str, version: str):
    return zip_response(module_name, version)
