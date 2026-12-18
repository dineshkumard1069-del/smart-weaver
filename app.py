import os
from datetime import datetime, timedelta, timezone
from functools import wraps
import bcrypt
import certifi
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
import jwt
from pymongo import MongoClient

load_dotenv()

app = Flask(__name__, static_folder=".", static_url_path="")
CORS(app)

mongo_uri = os.getenv("MONGO_URI")
secret_key = os.getenv("SECRET_KEY", "change_this_secret_key")

client = MongoClient(mongo_uri, tlsCAFile=certifi.where())
db = client["smart_weaver_db"]

users_col = db["users"]
products_col = db["products"]
orders_col = db["orders"]


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Token missing"}), 401
        token = auth_header.split(" ", 1)[1].strip()
        try:
            payload = jwt.decode(token, secret_key, algorithms=["HS256"])
            request.user_email = payload["email"]
        except Exception:
            return jsonify({"error": "Invalid or expired token"}), 401
        return f(*args, **kwargs)

    return decorated


@app.route("/", methods=["GET"])
def home():
    return send_from_directory(".", "index.html")


@app.route("/manifest.json", methods=["GET"])
def manifest():
    return send_from_directory(".", "manifest.json")


@app.route("/sw.js", methods=["GET"])
def service_worker():
    return send_from_directory(".", "sw.js", mimetype="application/javascript")


@app.route("/favicon.ico", methods=["GET"])
def favicon():
    return "", 204


@app.route("/api/signup", methods=["POST"])
def signup():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password required"}), 400

    if users_col.find_one({"email": email}):
        return jsonify({"error": "Email already registered"}), 409

    hashed_pw = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    users_col.insert_one({
        "email": email,
        "password_hash": hashed_pw,
        "account_type": None,
        "name": "",
        "company_name": "",
        "company_details": "",
        "phone": "",
        "address": "",
        "created_at": datetime.now(timezone.utc),
    })
    return jsonify({"message": "Account created successfully"}), 201


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    user = users_col.find_one({"email": email})
    if not user:
        return jsonify({"error": "wrong"}), 401

    stored_hash = (user.get("password_hash") or "").encode("utf-8")
    if not stored_hash or not bcrypt.checkpw(password.encode("utf-8"), stored_hash):
        return jsonify({"error": "Invalid password"}), 401

    token = jwt.encode(
        {
            "email": email,
            "exp": datetime.now(timezone.utc) + timedelta(days=7),
        },
        secret_key,
        algorithm="HS256",
    )

    return jsonify({
        "message": "Login successful",
        "token": token,
        "user": {
            "email": user["email"],
            "account_type": user.get("account_type"),
            "name": user.get("name", ""),
            "company_name": user.get("company_name", ""),
            "company_details": user.get("company_details", ""),
            "phone": user.get("phone", ""),
            "address": user.get("address", ""),
        },
    }), 200


@app.route("/api/profile", methods=["POST"])
@token_required
def save_profile():
    data = request.get_json() or {}
    account_type = (data.get("account_type") or "individual").strip().lower()

    update_fields = {
        "account_type": account_type,
        "name": (data.get("name") or "").strip(),
        "company_name": (data.get("company_name") or "").strip(),
        "company_details": (data.get("company_details") or "").strip(),
        "phone": (data.get("phone") or "").strip(),
        "address": (data.get("address") or "").strip(),
        "updated_at": datetime.now(timezone.utc),
    }

    users_col.update_one({"email": request.user_email}, {"$set": update_fields})
    return jsonify({"message": "Profile saved", "profile": update_fields}), 200


@app.route("/api/products", methods=["GET"])
def get_products():
    category = (request.args.get("category") or "").strip().lower()
    query = {"category": category} if category else {}
    items = []
    for doc in products_col.find(query).sort("created_at", -1):
        items.append({
            "id": str(doc["_id"]),
            "category": doc.get("category"),
            "title": doc.get("title"),
            "description": doc.get("description", ""),
            "price": doc.get("price", 0),
            "image_url": doc.get("image_url", ""),
            "seller_email": doc.get("seller_email", ""),
        })
    return jsonify({"products": items}), 200


@app.route("/api/products", methods=["POST"])
@token_required
def add_product():
    data = request.get_json() or {}
    category = (data.get("category") or "").strip().lower()
    title = (data.get("title") or "").strip()
    price = data.get("price")

    if category not in ["yarn", "loom_part", "saree"] or not title or price is None:
        return jsonify({"error": "Valid category (yarn, loom_part, saree), title, and price required"}), 400

    new_doc = {
        "category": category,
        "title": title,
        "description": (data.get("description") or "").strip(),
        "price": float(price),
        "image_url": (data.get("image_url") or "").strip(),
        "seller_email": request.user_email,
        "created_at": datetime.now(timezone.utc),
    }
    result = products_col.insert_one(new_doc)
    new_doc["id"] = str(result.inserted_id)
    new_doc.pop("_id", None)
    new_doc.pop("created_at", None)
    return jsonify({"message": "Product added", "product": new_doc}), 201


@app.route("/api/orders", methods=["POST"])
@token_required
def create_order():
    data = request.get_json() or {}
    items = data.get("items") or []
    total_amount = data.get("total_amount")
    payment_method = (data.get("payment_method") or "Paytm").strip()

    if not items or total_amount is None:
        return jsonify({"error": "Items and total_amount required"}), 400

    order_doc = {
        "buyer_email": request.user_email,
        "items": items,
        "total_amount": float(total_amount),
        "payment_method": payment_method,
        "payment_status": data.get("payment_status", "Pending"),
        "payment_ref": (data.get("payment_ref") or "").strip(),
        "created_at": datetime.now(timezone.utc),
    }
    result = orders_col.insert_one(order_doc)
    return jsonify({
        "message": "Order saved to cloud",
        "order_id": str(result.inserted_id),
    }), 201


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
