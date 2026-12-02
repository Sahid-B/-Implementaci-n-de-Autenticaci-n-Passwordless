import json
import secrets
import time

from flask import Flask, request, jsonify, session, render_template
from webauthn import (
    generate_registration_options,
    verify_registration_response,
    options_to_json
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    ResidentKeyRequirement,
    UserVerificationRequirement
)

app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Strict"

RP_ID = "localhost"
ORIGIN = "https://localhost:5000"


from pathlib import Path

ARCHIVO_USUARIOS = Path("usuarios_g2.json")

def cargar_usuarios():
    if not ARCHIVO_USUARIOS.exists():
        return {}
    datos = json.loads(ARCHIVO_USUARIOS.read_text())
    return {
        nombre: {
            "credential_id": bytes.fromhex(info["credential_id"]),
            "public_key": bytes.fromhex(info["public_key"]),
            "sign_count": info["sign_count"]
        }
        for nombre, info in datos.items()
    }

def guardar_usuarios():
    datos = {
        nombre: {
            "credential_id": info["credential_id"].hex(),
            "public_key": info["public_key"].hex(),
            "sign_count": info["sign_count"]
        }
        for nombre, info in usuarios.items()
    }
    temporal = ARCHIVO_USUARIOS.with_suffix(".tmp")
    temporal.write_text(json.dumps(datos, indent=4))
    temporal.replace(ARCHIVO_USUARIOS)

usuarios = cargar_usuarios()

desafios = {}

@app.route("/")
def inicio():
    return render_template("index.html")

@app.post("/register/options")
def registro_opciones():
    usuario = request.json.get("usuario", "").strip()

    if not usuario or usuario in usuarios:
        return jsonify(error="Usuario invalido o existente"), 400

    opciones = generate_registration_options(
        rp_id=RP_ID,
        rp_name="ESPE Grupo 2 Zero Trust",
        user_name=usuario,
        user_id=secrets.token_bytes(32),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED
        )
    )

    desafios.pop(session.get("registro"), None)
    token = secrets.token_urlsafe(32)
    session["registro"] = token
    desafios[token] = (
        usuario, opciones.challenge, time.monotonic()
    )

    print("[G2] Desafio de registro generado")

    return jsonify(json.loads(options_to_json(opciones)))

@app.post("/register/verify")
def registro_verificar():
    pendiente = desafios.pop(session.pop("registro", None), None)

    if not pendiente:
        return jsonify(error="Desafio inexistente"), 400

    usuario, challenge, creado = pendiente

    if time.monotonic() - creado > 120 or usuario in usuarios:
        return jsonify(error="Registro expirado o duplicado"), 400

    try:
        resultado = verify_registration_response(
            credential=request.json,
            expected_challenge=challenge,
            expected_origin=ORIGIN,
            expected_rp_id=RP_ID,
            require_user_verification=True
        )

        usuarios[usuario] = {
            "credential_id": resultado.credential_id,
            "public_key": resultado.credential_public_key,
            "sign_count": resultado.sign_count
        }

        guardar_usuarios()
        print("[G2] Registro exitoso:", usuario)
        print("[G2] Clave publica almacenada")

        return jsonify(
            mensaje="Registro FIDO2 exitoso",
            usuario=usuario
        )

    except Exception as error:
        return jsonify(error=str(error)), 400


from webauthn import (
    generate_authentication_options,
    verify_authentication_response
)
from webauthn.helpers.structs import PublicKeyCredentialDescriptor

@app.post("/login/options")
def login_opciones():
    session.pop("usuario", None)
    session.pop("autenticado_en", None)
    desafios.pop(session.pop("login", None), None)

    usuario = request.json.get("usuario", "").strip()

    if usuario not in usuarios:
        return jsonify(error="Usuario no registrado"), 404

    opciones = generate_authentication_options(
        rp_id=RP_ID,
        allow_credentials=[
            PublicKeyCredentialDescriptor(
                id=usuarios[usuario]["credential_id"]
            )
        ],
        user_verification=UserVerificationRequirement.REQUIRED
    )

    token = secrets.token_urlsafe(32)
    session["login"] = token
    desafios[token] = (
        usuario, opciones.challenge, time.monotonic()
    )

    print("[G2] Desafio de autenticacion generado")

    return jsonify(json.loads(options_to_json(opciones)))

@app.post("/login/verify")
def login_verificar():
    pendiente = desafios.pop(session.pop("login", None), None)

    if not pendiente:
        return jsonify(error="Desafio inexistente"), 400

    usuario, challenge, creado = pendiente

    if time.monotonic() - creado > 120:
        return jsonify(error="Desafio expirado"), 400

    registro = usuarios[usuario]

    try:
        resultado = verify_authentication_response(
            credential=request.json,
            expected_challenge=challenge,
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            credential_public_key=registro["public_key"],
            credential_current_sign_count=registro["sign_count"],
            require_user_verification=True
        )

        if resultado.credential_id != registro["credential_id"]:
            return jsonify(error="Credencial incorrecta"), 401

        registro["sign_count"] = resultado.new_sign_count
        guardar_usuarios()

        session.clear()
        session["usuario"] = usuario
        session["autenticado_en"] = time.time()

        print("[G2] Firma criptografica verificada")
        print("[G2] Login Passwordless exitoso:", usuario)
        print("[G2] Contador de firmas:", resultado.new_sign_count)

        return jsonify(
            mensaje="Inicio de sesion Passwordless exitoso",
            usuario=usuario
        )

    except Exception:
        return jsonify(error="Autenticacion rechazada"), 401



from datetime import datetime
from zoneinfo import ZoneInfo

def verificar_contexto():
    ip = request.remote_addr
    ahora = datetime.now(ZoneInfo("America/Guayaquil"))
    dispositivo = request.headers.get(
        "X-Device-State", "no_confiable"
    )

    return {
        "ip": ip,
        "ip_permitida": ip in ("127.0.0.1", "::1"),
        "hora": ahora.strftime("%H:%M:%S"),
        "horario_permitido": 7 <= ahora.hour < 22,
        "dispositivo": dispositivo,
        "dispositivo_confiable": dispositivo == "confiable"
    }


@app.get("/protected")
def acceso_protegido():
    contexto = verificar_contexto()
    usuario = session.get("usuario")

    print("[G2] Evaluacion Zero Trust:", contexto)

    if not usuario or usuario not in usuarios:
        return jsonify(
            mensaje="Autenticacion FIDO2 requerida",
            contexto=contexto,
            decision="DENEGADO"
        ), 401

    permitido = (
        contexto["ip_permitida"]
        and contexto["horario_permitido"]
        and contexto["dispositivo_confiable"]
    )

    if not permitido:
        session.clear()
        print("[G2] ABAC: acceso denegado")
        print("[G2] Sesion revocada")

        return jsonify(
            mensaje="Acceso denegado. Debe autenticarse nuevamente",
            contexto=contexto,
            decision="DENEGADO"
        ), 403

    print("[G2] ABAC: acceso permitido")

    return jsonify(
        mensaje="Acceso permitido - Zero Trust",
        contexto=contexto,
        decision="PERMITIDO",
        usuario=usuario,
        recurso="Informacion protegida del Grupo 2"
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        ssl_context=("grupo2_cert.pem", "grupo2_key.pem")
    )
