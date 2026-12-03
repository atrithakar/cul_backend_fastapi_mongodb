import os
import shutil
import tempfile
from secrets import token_hex

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from motor.motor_asyncio import AsyncIOMotorDatabase
from rapidfuzz import process
from starlette.responses import JSONResponse
from werkzeug.security import check_password_hash, generate_password_hash

import storage
from database import get_database, get_next_sequence_value
from repository import clone, module_name_from_url, prepare_module, remove_tree

router = APIRouter()
templates = Jinja2Templates(directory="templates")

DEMO_EMAIL = "test@cul.com"
DEMO_ERROR = "This is a demo account, it is read-only."

# (email, repository URL) -> verification code
temp_link_code_map = {}


def page(request: Request, template: str, **context):
    return templates.TemplateResponse(template, {"request": request, **context})


def to_login():
    return RedirectResponse(url="/", status_code=303)


async def profile_page(request: Request, db, **context):
    email = request.session.get("email")
    profile = await db["users"].find_one({"email": email})
    modules = await db["modules"].find({"associated_user": email}).to_list(None)
    return page(request, "profile.html", profile=profile, modules=modules, **context)


async def owned_module(request: Request, db, module_id: int):
    """Returns (module, None) if the user may modify it, else (None, error message)."""
    email = request.session.get("email")
    if email == DEMO_EMAIL:
        return None, DEMO_ERROR
    module = await db["modules"].find_one({"module_id": module_id})
    if not module or module.get("associated_user") != email:
        return None, "Module not found"
    return module, None


def fetch_into_store(url: str, module_name: str, verify_code: str = None):
    """Clones into a temporary folder and replaces the stored module only if every check passes."""
    os.makedirs(storage.BASE_DIR, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=".") as workspace:
        fresh = os.path.join(workspace, module_name)
        clone(url, fresh)
        if verify_code is not None:
            verify_path = os.path.join(fresh, "cul_verify.txt")
            if not os.path.isfile(verify_path):
                raise ValueError("cul_verify.txt not found")
            with open(verify_path, "r", encoding="utf-8") as f:
                if f.read().strip() != verify_code:
                    raise ValueError("Verification code mismatch")
        prepare_module(fresh)
        remove_tree(os.path.join(fresh, ".git"))
        target = os.path.join(storage.BASE_DIR, module_name)
        remove_tree(target)
        shutil.move(fresh, target)


@router.get("/", response_class=HTMLResponse)
async def login_page(request: Request):
    '''
    This function serves the login page.

    Args:
        request (Request): The request object.

    Returns:
        HTMLResponse: The HTML response containing the login page.

    Raises:
        None
    '''
    return templates.TemplateResponse("index.html", {"request": request})


@router.post("/", response_class=HTMLResponse)
async def login_webui(request: Request, email: str = Form(...), password: str = Form(...), db: AsyncIOMotorDatabase = Depends(get_database)):
    '''
    This function logs in a user and sets the session email.

    Args:
        request (Request): The request object.
        email (str): The email of the user.
        password (str): The password of the user.
        db (AsyncIOMotorDatabase): The database object.

    Returns:
        HTMLResponse: The HTML response containing the login page with an error message if the login fails.
        RedirectResponse: The redirect response to the main page if the login is successful.

    Raises:
        None
    '''
    user = await db["users"].find_one({"email": email})
    if not user or not check_password_hash(user["password"], password):
        return templates.TemplateResponse("index.html", {"request": request, "error": "Invalid email or password"})
    
    request.session["email"] = email
    return RedirectResponse(url="/main_page", status_code=303)


@router.get("/signup", response_class=HTMLResponse)
async def signup_page(request: Request):
    '''
    This function serves the signup page.

    Args:
        request (Request): The request object.

    Returns:
        HTMLResponse: The HTML response containing the signup page.

    Raises:
        None
    '''
    return templates.TemplateResponse("signup.html", {"request": request})


@router.post("/signup", response_class=HTMLResponse)
async def signup_user_webui(request: Request, email: str = Form(...), password: str = Form(...), first_name: str = Form(...), last_name: str = Form(...), username: str = Form(...), db: AsyncIOMotorDatabase = Depends(get_database)):
    '''
    This function signs up a user and inserts the user into the database if the username or the email does not already exist.

    Args:
        request (Request): The request object.
        email (str): The email of the user.
        password (str): The password of the user.
        first_name (str): The first name of the user.
        last_name (str): The last name of the user.
        username (str): The username of the user.
        db (AsyncIOMotorDatabase): The database object.

    Returns:
        HTMLResponse: The HTML response containing the signup page with an error message if the user already exists.
        RedirectResponse: The redirect response to the login page if the signup is successful.

    Raises:
        None
    '''
    user_exists = await db["users"].find_one({"email": email})
    if user_exists:
        return templates.TemplateResponse("signup.html", {"request": request, "error": "User already exists"})
    
    user_name_exists = await db["users"].find_one({"username": username})
    if user_name_exists:
        return templates.TemplateResponse("signup.html", {"request": request, "error": "Username already exists, pick a different username."})

    hashed_password = generate_password_hash(password)
    user = {"email": email, "password": hashed_password, "first_name": first_name, "last_name": last_name, "username": username}
    await db["users"].insert_one(user)
    return RedirectResponse(url="/", status_code=303)


@router.post("/change_password", response_class=HTMLResponse)
async def change_password_webui(request: Request, old_password: str = Form(...), new_password: str = Form(...), db: AsyncIOMotorDatabase = Depends(get_database)):
    '''
    This function changes the password of the user by validating the old password and updating the new password in the database.
    If a user is not logged in, it redirects to the login page.

    Args:
        request (Request): The request object.
        old_password (str): The old password of the user.
        new_password (str): The new password of the user.
        db (AsyncIOMotorDatabase): The database object.

    Returns:
        HTMLResponse: The HTML response containing the profile page with an error message if the old password is incorrect.
        HTMLResponse: The HTML response containing the profile page with a success message if the password is changed successfully.

    Raises:
        None
    '''
    if not request.session.get("email"):
        return RedirectResponse(url="/", status_code=303)
        
    profile = await db["users"].find_one({"email": request.session.get("email")})
    
    if request.session.get("email") == "test@cul.com":
        return templates.TemplateResponse("profile.html",  {"request": request, "error": "This is a demo account, you can't change password.", "profile": profile})
    
    if request.session.get("email") != profile.get("email"):
        return templates.TemplateResponse("index.html", {"request": request, "error": "You are not authorized to change the password"})

    if not check_password_hash(profile["password"], old_password):
        return templates.TemplateResponse("profile.html", {"request": request, "error": "Old password is incorrect", "profile": profile})
    
    new_hashed_password = generate_password_hash(new_password)
    await db["users"].update_one({"email": request.session.get("email")}, {"$set": {"password": new_hashed_password}})
    return templates.TemplateResponse("profile.html", {"request": request, "success": "Password changed successfully", "profile": profile})


@router.get("/main_page", response_class=HTMLResponse)
async def main_page_webui(request: Request):
    '''
    This function serves the main page if the user is logged in else redirects to the login page.
    if the user is not logged in, it redirects to the login page.

    Args:
        request (Request): The request object.

    Returns:
        HTMLResponse: The HTML response containing the main page if the user is logged in.
        RedirectResponse: The redirect response to the login page if the user is not logged in.

    Raises:
        None
    '''
    if not request.session.get("email"):
        return RedirectResponse(url="/", status_code=303)
    
    return templates.TemplateResponse("main_page.html", {"request": request})


@router.post("/main_page", response_class=HTMLResponse)
async def main_page_search(request: Request, module_name: str = Form(...)):
    '''
    This function searches for the module name in the BASE_DIR and returns the versions of the modules if found.
    if the user is not logged in, it redirects to the login page.

    Args:
        request (Request): The request object.
        module_name (str): The name of the module to search for.

    Returns:
        HTMLResponse: The HTML response containing the main page with the module versions if found.
        HTMLResponse: The HTML response containing the main page with an error message if no matching modules are found.

    Raises:
        None
    '''
    if not request.session.get("email"):
        return RedirectResponse(url="/", status_code=303)
    
    available_modules = [d for d in os.listdir(storage.BASE_DIR) if os.path.isdir(os.path.join(storage.BASE_DIR, d))] if os.path.isdir(storage.BASE_DIR) else []
    all_matches = process.extract(module_name, available_modules, limit=None)
    matched_modules = [match[0] for match in all_matches if match[1] > 70]
    
    module_versions_dict = {}
    error = None

    if matched_modules:
        for module_name in matched_modules:
            versions_json = os.path.join(storage.BASE_DIR, module_name, 'versions.json')
            if os.path.exists(versions_json):
                module_versions = storage.read_versions(module_name)
                module_versions_dict[module_name] = [item['version'] for item in module_versions.get('versions', [])]
            else:
                error = "Some modules were found, but versions could not be loaded."
        return templates.TemplateResponse("main_page.html", {"request": request, "module_versions": module_versions_dict, "error": error})
    else:
        error = "No matching modules found."
        return templates.TemplateResponse("main_page.html", {"request": request, "error": error})


@router.get("/upload_modules", response_class=HTMLResponse)
async def upload_modules_page(request: Request):
    '''
    This function serves the "upload modules" page.
    If the user is not logged in, it redirects to the login page.

    Args:
        request (Request): The request object.

    Returns:
        HTMLResponse: The HTML response containing the "upload modules" page.

    Raises:
        None
    '''
    if not request.session.get("email"):
        return RedirectResponse(url="/", status_code=303)
    
    return templates.TemplateResponse("upload_modules.html", {"request": request})


@router.post("/generate_code")
async def generate_code(request: Request, data: dict):
    """Generates a temporary code that proves the user can write to the repository."""
    email = request.session.get("email")
    if not email:
        return JSONResponse(status_code=401, content={"error": "Login required"})
    if email == DEMO_EMAIL:
        return JSONResponse(status_code=403, content={"error": DEMO_ERROR})
    link = data.get("github_repo_link")
    if not isinstance(link, str) or not module_name_from_url(link):
        return JSONResponse(status_code=400, content={"error": "Invalid GitHub link"})

    code = token_hex(32)
    temp_link_code_map[(email, link)] = code
    return {"generated_code": code}


@router.post("/upload_modules", response_class=HTMLResponse)
async def upload_modules_webui(request: Request, github_repo_link: str = Form(...), db: AsyncIOMotorDatabase = Depends(get_database)):
    """Adds a new module from a GitHub repository whose ownership has been verified."""
    email = request.session.get("email")
    if not email:
        return to_login()

    def fail(message):
        return page(request, "upload_modules.html", error=message)

    if email == DEMO_EMAIL:
        return fail(DEMO_ERROR)
    module_name = module_name_from_url(github_repo_link)
    if not module_name:
        return fail("Invalid GitHub link")
    if await db["modules"].find_one({"module_name": module_name}):
        return fail("Module already exists")
    code = temp_link_code_map.get((email, github_repo_link))
    if not code:
        return fail("Repository verification code not generated for this link")

    try:
        fetch_into_store(github_repo_link, module_name, verify_code=code)
    except (ValueError, HTTPException) as e:
        return fail(getattr(e, "detail", str(e)))

    await db["modules"].insert_one({
        "module_id": await get_next_sequence_value("module_id"),
        "module_name": module_name,
        "module_url": github_repo_link,
        "associated_user": email,
    })
    del temp_link_code_map[(email, github_repo_link)]
    return RedirectResponse(url="/main_page", status_code=303)


@router.post("/delete_module/{module_id}", response_class=HTMLResponse)
async def delete_module_webui(request: Request, module_id: int, db: AsyncIOMotorDatabase = Depends(get_database)):
    """Deletes a module owned by the logged in user."""
    if not request.session.get("email"):
        return to_login()
    module, error = await owned_module(request, db, module_id)
    if error:
        return await profile_page(request, db, error=error)

    if storage.is_valid_name(module["module_name"]):
        remove_tree(os.path.join(storage.BASE_DIR, module["module_name"]))
    await db["modules"].delete_one({"module_id": module_id})
    return await profile_page(request, db, success="Module deleted")


@router.post("/update_module/{module_id}", response_class=HTMLResponse)
async def update_module_webui(request: Request, module_id: int, db: AsyncIOMotorDatabase = Depends(get_database)):
    """Fetches the repository again. The stored copy is kept if the new one is invalid."""
    if not request.session.get("email"):
        return to_login()
    module, error = await owned_module(request, db, module_id)
    if error:
        return await profile_page(request, db, error=error)

    url, name = module["module_url"], module["module_name"]
    if module_name_from_url(url) != name:
        return await profile_page(request, db, error="Stored repository link is invalid")
    try:
        fetch_into_store(url, name)
    except (ValueError, HTTPException) as e:
        return await profile_page(request, db, error=getattr(e, "detail", str(e)))
    return await profile_page(request, db, success="Module updated")


@router.get("/info/{module}/{version}", response_class=HTMLResponse)
async def get_module_info_webui(request: Request, module: str, version: str):
    '''
    This function serves the module information page where it displays various module information like author, description, license, and dependencies.
    If the user is not logged in, it redirects to the login page.

    Args:
        request (Request): The request object.
        module (str): The name of the module.
        version (str): The version of the module.

    Returns:
        HTMLResponse: The HTML response containing the module information page.
        HTMLResponse: The HTML response containing an error message if the module/version is not found.

    Raises:
        None
    '''
    if not request.session.get("email"):
        return RedirectResponse(url="/", status_code=303)

    try:
        module_info = storage.read_json(os.path.join(storage.module_dir(module, version), 'module_info.json'))
    except HTTPException:
        return HTMLResponse(content="<h1>Error 404: Module/Version not found.</h1>", status_code=404)

    deps = module_info.get('requires', [])
    data = {
        "ModuleName": module,
        "Version": version,
        "Author": module_info.get('author'),
        "Description": module_info.get('description'),
        "License": module_info.get('license'),
        "Dependencies": {dep.partition('==')[0]: dep.partition('==')[2] for dep in deps} if deps else None,
    }
    return templates.TemplateResponse("version_info.html", {"request": request, "data": data})


@router.get("/profile", response_class=HTMLResponse)
async def get_profile_webui(request: Request, db: AsyncIOMotorDatabase = Depends(get_database)):
    '''
    This function serves the profile page of the user if the user is logged in else redirects to the login page.
    If the user is not logged in, it redirects to the login page.

    Args:
        request (Request): The request object.
        db (AsyncIOMotorDatabase): The database object.

    Returns:
        HTMLResponse: The HTML response containing the profile page if the user is logged in.
        RedirectResponse: The redirect response to the login page if the user is not logged in.

    Raises:
        None
    '''
    if not request.session.get("email"):
        return RedirectResponse(url="/", status_code=303)

    return await profile_page(request, db)


@router.get("/logout", response_class=RedirectResponse)
async def logout(request: Request):
    '''
    This function logs out the user by popping the email from the session.
    If the user is not logged in, it redirects to the login page.

    Args:
        request (Request): The request object.

    Returns:
        RedirectResponse: The redirect response to the login page.

    Raises:
        None
    '''
    if not request.session.get("email"):
        return RedirectResponse(url="/", status_code=303)

    request.session.pop("email", None)
    return RedirectResponse(url="/")