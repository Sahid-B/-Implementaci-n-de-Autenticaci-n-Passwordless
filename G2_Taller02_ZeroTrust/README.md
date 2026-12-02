# Taller Nro. 02 – Autenticación Passwordless bajo Arquitectura Zero Trust

Grupo 2 – Seguridad Informática (NRC 32824), ESPE.
Aplicación Flask con registro e inicio de sesión sin contraseña (WebAuthn / FIDO2) y política de acceso ABAC (IP, hora y estado del dispositivo), servida por HTTPS en `https://localhost:5000`.

## Contenido

| Archivo | Función |
|---|---|
| `app.py` | Servidor Flask: HTTPS, registro e inicio de sesión WebAuthn, verificación de contexto y política ABAC. |
| `templates/index.html` | Interfaz de la aplicación. |
| `requirements.txt` | Dependencias de Python. |
| `README.md` | Estas instrucciones. |

El paquete no incluye el certificado, la clave privada ni el archivo de usuarios (`usuarios_g2.json`). El certificado y la clave se generan con los comandos de abajo; `usuarios_g2.json` se crea al registrar el primer usuario.

## Requisitos

Kali Linux con Python 3, `python3-venv`, `openssl` y Chromium. Para confiar en el certificado se usa `certutil` (paquete `libnss3-tools`).

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip openssl chromium libnss3-tools
```

## 1. Instalar las dependencias

Desde la carpeta del proyecto:

```bash
cd G2_Taller02_ZeroTrust
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## 2. Generar el certificado y la clave privada HTTPS

Certificado X.509 autofirmado (RSA 2048, 365 días, CN=localhost con SAN `localhost`). Los dos archivos deben quedar en la misma carpeta que `app.py`, con estos nombres:

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout grupo2_key.pem -out grupo2_cert.pem -days 365 \
  -subj "/C=EC/O=ESPE/OU=Grupo2/CN=localhost" \
  -addext "subjectAltName=DNS:localhost"
chmod 600 grupo2_key.pem
```

Verificación opcional:

```bash
openssl x509 -in grupo2_cert.pem -noout -subject -dates
```

## 3. Hacer que Chromium confíe en el certificado

WebAuthn exige un contexto seguro. Para que Chromium acepte el certificado autofirmado, se importa en la base NSS del usuario:

```bash
mkdir -p $HOME/.pki/nssdb
certutil -d sql:$HOME/.pki/nssdb -N --empty-password   # solo si la base no existe
certutil -d sql:$HOME/.pki/nssdb -A -t "P,," -n "ESPE Grupo 2 Zero Trust" -i grupo2_cert.pem
certutil -d sql:$HOME/.pki/nssdb -L
```

Reinicie Chromium después de importar el certificado.

## 4. Ejecutar la aplicación

```bash
source venv/bin/activate
python3 app.py
```

Abra `https://localhost:5000` en Chromium (use `localhost`, no `127.0.0.1`: el rpId de WebAuthn es `localhost`).

## 5. Autenticador virtual (sin llave física)

1. Abra las herramientas de desarrollo (F12) y la pestaña **WebAuthn** (menú ⋮ → Más herramientas → WebAuthn).
2. Active **Enable virtual authenticator environment** y agregue un autenticador (protocolo `ctap2`, transporte `internal`, con *resident keys* y *user verification* activados).
3. En la página, escriba un usuario y use **Registrar FIDO2** y luego **Iniciar sesion FIDO2**.
4. Pruebe **Evaluar acceso protegido** con el estado del dispositivo «confiable» y «no confiable».

La verificación de usuario del autenticador virtual es simulada.

## Notas

- La clave de firma de las sesiones se genera en cada arranque; al reiniciar el servidor las sesiones activas dejan de ser válidas.
- El servidor de desarrollo de Flask es solo para fines de laboratorio.
- No suba `grupo2_key.pem` ni `usuarios_g2.json` a repositorios públicos.
