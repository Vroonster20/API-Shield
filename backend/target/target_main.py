"""
Fake target API -- the app being "protected."

This is a small, standalone FastAPI app with its own DB. It knows
nothing about the gateway -- it just behaves like a real app would.
The gateway (app/routes/gateway.py) forwards approved requests here.

Run standalone with:
    python -m uvicorn target.target_main:app --reload --port 8001
"""
from fastapi import FastAPI, HTTPException,status,Request
from httpx import AsyncClient
import bcrypt
from datetime import datetime
from contextlib import asynccontextmanager
from app.security.signing import (
    validateSignature,
    create_user_token,
    verify_user_token,
)

import uvicorn

if __package__:
    from . import target_db as target_db_module
    from .target_db import (
        addwebhook,
        check_username,
        create_target_tables,
        fill_user_table,
        get_target_db,
        retrieve_password,
    )
else:
    import target_db as target_db_module
    from target_db import (
        addwebhook,
        check_username,
        create_target_tables,
        fill_user_table,
        get_target_db,
        retrieve_password,
    )


@asynccontextmanager
async def lifespan(app:FastAPI):
    create_target_tables()
    fill_user_table()
    yield

app = FastAPI(title="Fake Target API",lifespan=lifespan)
client = AsyncClient()


def bearer_payload(request: Request) -> dict:
    authorization = request.headers.get("Authorization")
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing or invalid bearer token")
    parts = authorization.split(None, 1)
    if len(parts) != 2:
        raise HTTPException(status_code=401, detail="missing or invalid bearer token")
    token = parts[1].strip()
    if not token:
        raise HTTPException(status_code=401, detail="missing or invalid bearer token")
    return verify_user_token(token)


def get_user(username: str) -> dict | None:
    with target_db_module.get_target_db() as conn:
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "customer_id" in columns:
            row = conn.execute(
                "SELECT username, password, customer_id FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT username, password FROM users WHERE username = ?",
                (username,),
            ).fetchone()
    if row is None:
        return None
    return dict(row)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/login")
async def login(data:Request):
    route=b"/login"
    try:
        body = await data.json()
    except Exception:
        raise HTTPException(status_code=401, detail="incorrect username or password")
    signature = data.headers.get("Gateway-Signature")
    nonce = data.headers.get("Nonce")
    if nonce is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request missing verification data"
        )
    #nonce = bytes.fromhex(nonce)
    body_for_verification = await data.body()
    validateSignature(
        given_sig=signature,
        request_body=body_for_verification,
        route=route,
        nonce=nonce
    )

    invalid_credentials = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="incorrect username or password",
    )

    if not isinstance(body, dict):
        raise invalid_credentials

    given_user = body.get("username")
    given_password = body.get("password")

    if (
        not isinstance(given_user, str)
        or not given_user
        or not isinstance(given_password, str)
        or not given_password
    ):
        raise invalid_credentials

    password_bytes = given_password.encode("utf-8")

    if len(password_bytes) > 72:
        raise invalid_credentials

    user = get_user(given_user)
    if user is None:
        raise invalid_credentials

    hashed_password = user["password"]
    if isinstance(hashed_password, str):
        hashed_password = hashed_password.encode("utf-8")
    if not bcrypt.checkpw(password_bytes, hashed_password):
        raise invalid_credentials

    customer_id = int(user.get("customer_id") or 0)
    access_token = create_user_token(given_user, customer_id)
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "username": given_user,
    }

@app.get("/orders")
async def get_orders(request:Request):
    route = b"/orders"
    signature = request.headers.get("Gateway-Signature")
    raw_body = await request.body()
    nonce = request.headers.get("Nonce")
    if nonce is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request missing verification data"
        )
    #nonce = bytes.fromhex(nonce)
    validateSignature(
        given_sig=signature,
        request_body=raw_body,
        route=route,
        nonce=nonce
    )
    token_payload = bearer_payload(request)
    params = dict(request.query_params)
    cust_id = params.get("Customer ID")
    if cust_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="no parameter 'Customer ID' specified in request"
        )
    try:
        requested_customer_id = int(cust_id)
    except (TypeError, ValueError):
        raise HTTPException(status_code=403, detail="customer ID does not match authenticated user")
    if requested_customer_id != token_payload["customer_id"]:
        raise HTTPException(status_code=403, detail="customer ID does not match authenticated user")
    customer_orders = []
    with target_db_module.get_target_db() as conn:
        query = """
                    SELECT "Order ID","Date Order was placed",
                    "Product ID", "Quantity Ordered",
                    "Total Retail Price for This Order" FROM "orders"
                    WHERE "Customer ID" = ?
                    """
        orders = conn.execute(query, (cust_id,))
        if not orders:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Customer ID not found"
            )
        for order in orders:
            o_id,date_placed, p_id, quantity, price = order
            customer_orders.append({
                "Order ID":o_id,
                "Date Order Placed": date_placed,
                "Product ID": p_id,
                "Quantity": quantity,
                "Price":price
            })
    return customer_orders


@app.get("/orders/me")
async def get_my_orders(request: Request):
    route = b"/orders/me"
    signature = request.headers.get("Gateway-Signature")
    raw_body = await request.body()
    nonce = request.headers.get("Nonce")
    if nonce is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request missing verification data"
        )
    validateSignature(
        given_sig=signature,
        request_body=raw_body,
        route=route,
        nonce=nonce
    )
    token_payload = bearer_payload(request)
    customer_id = token_payload["customer_id"]
    customer_orders = []
    with target_db_module.get_target_db() as conn:
        orders = conn.execute(
            """
            SELECT "Order ID","Date Order was placed",
                   "Product ID", "Quantity Ordered",
                   "Total Retail Price for This Order"
            FROM "orders" WHERE "Customer ID" = ?
            """,
            (customer_id,),
        ).fetchall()
    for o_id, date_placed, p_id, quantity, price in orders:
        customer_orders.append({
            "Order ID": o_id,
            "Date Order Placed": date_placed,
            "Product ID": p_id,
            "Quantity": quantity,
            "Price": price,
        })
    return customer_orders
            
@app.post("/db/orders")
async def order(request:Request):
    route=b"/db/orders"
    signature = request.headers.get("Gateway-Signature")
    body_for_verification = await request.body()
    nonce = request.headers.get("Nonce")
    if nonce is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request missing verification data"
        )
    #nonce = bytes.fromhex(nonce)
    validateSignature(
        given_sig=signature,
        request_body=body_for_verification,
        route=route,
        nonce=nonce
    )
    token_payload = bearer_payload(request)

    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid json format")
    if not isinstance(data, dict):
        raise HTTPException(status_code=422, detail="Invalid json format")
    try:
        requested_customer_id = int(data.get("cust_id", -1))
    except (TypeError, ValueError):
        raise HTTPException(status_code=403, detail="customer ID does not match authenticated user")
    if requested_customer_id != token_payload["customer_id"]:
        raise HTTPException(status_code=403, detail="customer ID does not match authenticated user")
    with target_db_module.get_target_db() as conn:
        id_check = conn.execute('INSERT INTO orders ("Customer ID","Customer Status","Date Order was Placed","Order ID","Product ID","Quantity Ordered","Total Retail Price for This Order") VALUES (?,?,?,?,?,?,?) RETURNING "Customer ID"',
                     (data.get("cust_id"),data.get("customer_status"),
                      data.get("date_ordered"),data.get("o_id"), 
                      data.get("p_id"), data.get("quantity"),
                      data.get("price"),))
        id = id_check.fetchone()
        if id:
            return {
                "message": "Order recieved successfully!"
            }
        else:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Order insert failed",
            )

@app.post("/webhooks/payments",status_code=status.HTTP_200_OK)
async def payments_webhook(request:Request):
    route = b"/webhooks/payments"
    #checks for signature from gateway
    signature = request.headers.get("Gateway-Signature")
    body = await request.body()
    nonce = request.headers.get("Nonce")
    if nonce is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request missing verification data"
        )
    #nonce = bytes.fromhex(nonce)
    validateSignature(
        given_sig=signature,
        request_body=body,
        route=route,
        nonce=nonce
    )
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid json format"
        )
    
    event_type = data.get("type")
    if event_type=="payment_intent.succeeded":
        payment_object = data.get("data").get("id")
        timestamp = datetime.now()
        with target_db_module.get_target_db() as conn:
            id_found = conn.execute("SELECT event_id FROM webhooks WHERE event_id = ?",(data.get("data").get("id"),)).fetchone()
        if not id_found:
            addwebhook(payment_object,timestamp)
        else:
            print("Duplicate recieved, ignoring......")


    return {"status:accepted"}


if __name__ == "__main__":
    uvicorn.run("target_main:app", port=8001, reload=True)