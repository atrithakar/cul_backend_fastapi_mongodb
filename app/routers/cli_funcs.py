'''Module metadata used by the CLI.'''
import os

from fastapi import APIRouter, Depends, HTTPException
from motor.motor_asyncio import AsyncIOMotorDatabase

from database import get_database
from storage import latest_version, module_dir, read_json, read_versions

router = APIRouter()


@router.get("/get_latest_version/{module_name}")
async def get_latest_version(module_name: str):
    return {"latest": latest_version(module_name)}


@router.get("/get_versions/{module_name}")
async def get_versions(module_name: str):
    version_dir = module_dir(module_name, latest_version(module_name))
    info = read_json(os.path.join(version_dir, "module_info.json"))
    return {
        "all_versions": read_versions(module_name),
        "author": info.get("author"),
        "description": info.get("description"),
        "license": info.get("license"),
    }


@router.get("/get_modules")
async def get_module_names(db: AsyncIOMotorDatabase = Depends(get_database)):
    try:
        modules = await db["modules"].find().to_list(None)
    except Exception as e:
        print(f"Database error: {e}")
        raise HTTPException(status_code=500, detail="Database query failed")
    return [module["module_name"] for module in modules]
