"""
Detector de Phishing (Educativo)
=================================

Analiza URLs y correos electrónicos para detectar indicios típicos de
phishing y asigna una puntuación de riesgo.

Este script es DIDÁCTICO: ningún detector basado en reglas es infalible.
Los atacantes reales evolucionan. Úsalo para aprender qué señales mirar,
no como única defensa.

No se conecta a internet: nunca visita las direcciones que analiza.

Uso:
    python detector_phishing.py                      (menú interactivo)
    python detector_phishing.py url URL [URL ...]
    python detector_phishing.py correo ARCHIVO.eml
    python detector_phishing.py lista ARCHIVO.txt --formato csv
"""

import argparse
import csv
import ipaddress
import json
import re
import sys
import unicodedata
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

__version__ = "2.0.0"


# ---------------------------------------------------------------------------
# Listas y patrones de referencia
# ---------------------------------------------------------------------------

# TLDs que aparecen con frecuencia en campañas de phishing (gratuitos
# o muy baratos). No significa que sean malos por definición.
TLDS_SOSPECHOSOS = {
    "tk", "ml", "ga", "cf", "gq",   # Freenom (históricamente abusados)
    "xyz", "top", "club", "click", "country", "stream", "gdn",
    "work", "support", "rest", "fit", "loan", "men", "review",
    "bond", "buzz", "cam", "casa", "cc", "cfd", "cyou", "help", "homes",
    "host", "icu", "ink", "lat", "link", "lol", "ltd", "monster", "mov",
    "online", "qpon", "quest", "sbs", "shop", "site", "town", "vip",
    "website", "zip", "zone",
}

# Servicios de acortado de URLs: ocultan el destino real.
ACORTADORES = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "shorturl.at", "rebrand.ly", "cutt.ly",
    "tiny.cc", "lnkd.in", "t.ly", "v.gd", "rb.gy", "s.id", "qrco.de",
    "bl.ink", "shorter.me", "acortar.link",
}

# Plataformas donde cualquiera publica gratis bajo un subdominio propio.
# Son servicios legítimos, pero su nombre no avala a quien publica.
ALOJAMIENTO_GRATUITO = {
    "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com",
    "vercel.app", "netlify.app", "github.io", "gitlab.io", "gitbook.io",
    "webflow.io", "weebly.com", "weeblysite.com", "godaddysites.com",
    "wixsite.com", "wixstudio.com", "square.site", "framer.app",
    "framer.website", "framer.ai", "framer.media", "typedream.app",
    "replit.app", "replit.dev", "repl.co", "glitch.me", "surge.sh",
    "web.app", "firebaseapp.com", "herokuapp.com", "onrender.com",
    "railway.app", "zeabur.app", "lovable.app", "bolt.host", "zapier.app",
    "azurewebsites.net", "azurefd.net", "amplifyapp.com",
    "ondigitalocean.app", "backblazeb2.com", "linodeobjects.com",
    "edgeone.app", "edgeone.dev", "wasmer.app", "dweb.link",
    "duckdns.org", "dynv6.net", "dpdns.org", "ngrok.io", "ngrok-free.app",
    "jimdofree.com", "jimdosite.com", "webcindario.com", "iceiy.com",
    "000webhostapp.com", "mybluehost.me", "cprapid.com", "carrd.co",
    "strikingly.com", "wordpress.com", "ghost.io", "daftpage.com",
    "blogspot.com", "amazonaws.com", "blob.core.windows.net",
    "web.core.windows.net",
}

# Hosts oficiales donde cualquiera publica: aquí lo ajeno va en la ruta.
ALOJAMIENTO_POR_RUTA = {
    "sites.google.com", "storage.googleapis.com", "forms.gle",
}

# Segundos niveles que funcionan como sufijo: en "banco.com.co" el dominio
# registrado es "banco.com.co", no "com.co".
SEGUNDO_NIVEL = {
    "com", "co", "org", "net", "gob", "gov", "gouv", "edu", "ac", "go",
    "or", "ne", "nom", "mil", "ind", "web", "id", "govt", "sch", "my",
}

# Sufijos reservados a instituciones: no los puede registrar cualquiera.
SUFIJOS_RESTRINGIDOS = {"gob", "gov", "gouv", "govt", "edu", "mil"}

# Marcas suplantadas con frecuencia y sus dominios oficiales conocidos.
MARCAS_OFICIALES = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "google": {
        "google.com", "googleapis.com", "googleusercontent.com",
        "googleblog.com", "googlevideo.com", "googlesource.com",
        "google.github.io", "withgoogle.com", "googlegroups.com",
        "googletagmanager.com", "googlesyndication.com",
        "googleadservices.com", "google-analytics.com", "goo.gl",
    },
    "gmail": {"gmail.com"},
    "youtube": {"youtube.com", "youtu.be", "youtube-nocookie.com",
                "youtubekids.com"},
    "microsoft": {
        "microsoft.com", "microsoftonline.com", "microsoft365.com",
        "microsoftstore.com", "microsoft.github.io", "live.com",
        "sharepoint.com", "azure.com",
    },
    "office365": {"office365.com", "office.com"},
    "onedrive": {"onedrive.com"},
    "icloud": {"icloud.com"},
    "amazon": {
        "amazon.com", "amazon.es", "amazon.com.mx", "amazon.com.br",
        "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.it", "amazon.ca",
        "amazon.in", "amazon.co.jp", "amazon.com.au", "amazon.science",
        "amazon.jobs", "amazoncognito.com", "aboutamazon.com",
        "media-amazon.com", "ssl-images-amazon.com",
    },
    "netflix": {"netflix.com", "netflix.net", "netflixtechblog.com"},
    "facebook": {
        "facebook.com", "facebook.net", "facebookmail.com",
        "facebookbrand.com",
    },
    "instagram": {"instagram.com", "cdninstagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "tiktok": {"tiktok.com", "tiktokcdn.com", "tiktokv.com"},
    "telegram": {"telegram.org", "telegram.me", "t.me"},
    "steamcommunity": {"steamcommunity.com"},
    "metamask": {"metamask.io"},
    "linkedin": {"linkedin.com"},
    "spotify": {"spotify.com"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "roblox": {"roblox.com"},
    "airbnb": {"airbnb.com", "airbnb.es", "airbnb.mx", "airbnb.com.co"},
    "binance": {"binance.com", "binance.us", "binance.org"},
    "coinbase": {"coinbase.com"},
    "kucoin": {"kucoin.com"},
    "kraken": {"kraken.com"},
    "trezor": {"trezor.io"},
    "robinhood": {"robinhood.com"},
    "verizon": {"verizon.com", "verizonwireless.com"},
    "usps": {"usps.com"},
    "fedex": {"fedex.com"},
    "shopee": {"shopee.com"},
    "bbva": {
        "bbva.com", "bbva.es", "bbva.mx", "bbva.pe", "bbva.com.co",
        "bbva.com.ar", "bbvaresearch.com",
    },
    "caixabank": {"caixabank.com", "caixabank.es"},
    "bizum": {"bizum.es", "bizum.com"},
    "agenciatributaria": {"agenciatributaria.es"},
    "bancolombia": {"bancolombia.com", "grupobancolombia.com"},
    "davivienda": {"davivienda.com"},
    "nequi": {"nequi.com.co", "nequi.com"},
    "daviplata": {"daviplata.com"},
    "bancoestado": {"bancoestado.cl"},
    "banorte": {"banorte.com"},
    "interbank": {"interbank.pe"},
    "scotiabank": {
        "scotiabank.com", "scotiabank.com.mx", "scotiabank.com.pe",
        "scotiabank.cl",
    },
    "servientrega": {"servientrega.com"},
    "mercadolibre": {
        "mercadolibre.com", "mercadolivre.com.br", "mercadolibre.com.ar",
        "mercadolibre.com.mx", "mercadolibre.com.co", "mercadolibre.cl",
        "mercadolibre.com.pe", "mercadolibre.com.uy", "mercadolibre.com.ec",
    },
    "mercadopago": {
        "mercadopago.com", "mercadopago.com.br", "mercadopago.com.ar",
        "mercadopago.com.mx", "mercadopago.com.co", "mercadopago.cl",
    },
    # Marcas cuyo nombre es también una palabra o un apellido corriente.
    "apple": {"apple.com", "apple.news"},
    "meta": {"meta.com"},
    "ledger": {"ledger.com"},
    "outlook": {"outlook.com"},
    "santander": {
        "santander.com", "santander.com.mx", "santander.com.br",
        "santander.com.ar", "santander.cl", "santander.co.uk",
        "bancosantander.es",
    },
    "correos": {"correos.es", "correos.cl"},
    "hacienda": set(),
    "dhl": {"dhl.com", "dhl.de", "dhl.es"},
    "dpd": {"dpd.com", "dpd.co.uk", "dpd.de"},
    "ups": {"ups.com"},
    "claro": {"claro.com.co", "claro.com.pe", "claro.com.br"},
    "movistar": {"movistar.es", "movistar.com", "movistar.com.pe",
                 "movistar.com.co"},
    "yape": {"yape.com.pe"},
}

# De estas marcas sólo se avisa con fuerza si hay otra palabra gancho:
# "claro" o "apple" aparecen en muchísimos dominios legítimos.
MARCAS_AMBIGUAS = {
    "apple", "meta", "ledger", "outlook", "santander", "correos",
    "hacienda", "dhl", "dpd", "ups", "claro", "movistar", "yape",
}

MARCAS_SUPLANTADAS = set(MARCAS_OFICIALES)
DOMINIOS_OFICIALES = {d for ds in MARCAS_OFICIALES.values() for d in ds}

# Palabras corrientes que se parecen a una marca sin intención de imitarla.
PALABRAS_NORMALES = {
    "finance", "goggle", "goggles", "amazonas", "amazonia", "amazona",
    "amazone", "cloud", "paypay", "shopper", "shoper",
}

# Palabras que un atacante añade al dominio para que parezca un trámite.
PALABRAS_GANCHO = {
    "account", "accounts", "acceso", "actualizar", "actualizacion", "alert",
    "auth", "authentication", "banca", "billing", "bloqueo", "center",
    "client", "cliente", "clientes", "confirm", "confirmar", "cuenta",
    "cuentas", "customer", "desbloqueo", "entrega", "envio", "factura",
    "help", "ingresar", "ingreso", "invoice", "log", "login", "logon",
    "manage", "multa", "pago", "pagos", "paquete", "password", "pay",
    "payment", "portal", "recover", "recovery", "reembolso", "refund",
    "secure", "security", "segura", "seguridad", "seguro", "service",
    "sign", "signin", "soporte", "sso", "support", "suspended", "tracking",
    "unlock", "update", "validar", "verificacion", "verificar",
    "verification", "verify", "wallet", "webmail",
}

# Las más reveladoras se buscan también pegadas a otras: "kuconlloginn".
RAICES_GANCHO = (
    "login", "logon", "signin", "verif", "secur", "segur", "wallet",
    "account", "support", "soporte",
)

# Palabras con tono de urgencia / amenaza típicas en correos de phishing.
# Se buscan al principio de palabra: "suspendid" cubre suspendido/a.
PALABRAS_URGENCIA = {
    "urgente", "urgent", "inmediatamente", "de inmediato", "immediately",
    "suspendid", "suspended", "bloquead", "expirar",
    "expirará", "expires", "caducará", "última oportunidad", "actúa ahora",
    "acción requerida", "action required", "act now", "haga clic",
    "haz clic", "click aquí", "clic aquí", "click here", "limited time",
    "verifique", "verifica tu", "verify your", "confirme", "confirma tu",
    "confirm your", "en 24 horas", "en 24h", "within 24 hours", "ganador",
    "winner", "premio", "lotería", "herencia", "reembolso", "refund",
}

SALUDOS_GENERICOS = {
    "estimado cliente", "estimada cliente", "estimado usuario",
    "querido cliente", "querido usuario", "apreciado cliente",
    "dear customer", "dear user", "dear client", "dear account holder",
    "hola usuario", "estimado/a", "estimad@",
}

# Letras de otros alfabetos que se ven iguales que una latina
# (no exhaustivo, sólo educativo).
HOMOGRAFOS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "ѕ": "s", "і": "i",
    "ӏ": "l", "х": "x", "у": "y", "ј": "j", "ԁ": "d", "һ": "h", "ԛ": "q",
    "ԝ": "w", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "υ": "u",
    "ı": "i", "ɡ": "g", "ɑ": "a",
}

# Cambios de caracteres habituales para imitar una marca: paypa1, rnicrosoft.
SUSTITUCIONES = (
    ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"),
    ("rn", "m"), ("vv", "w"),
)

EXT_EJECUTABLE = (
    "exe|scr|js|jse|vbs|vbe|wsf|bat|cmd|jar|ps1|hta|msi|lnk|com|pif|apk|"
    "iso|img|vhd"
)
EXT_CONTENEDOR = "zip|rar|7z|html|htm|shtml|svg|docm|xlsm|pptm|one"
EXT_DOCUMENTO = (
    "pdf|docx?|xlsx?|pptx?|txt|csv|rtf|jpe?g|png|gif|mp3|mp4|xml|html?"
)
RE_DOBLE_EXT = re.compile(
    rf"\.(?:{EXT_DOCUMENTO})\.(?:{EXT_EJECUTABLE}|{EXT_CONTENEDOR})$"
)
RE_EXT_EJECUTABLE = re.compile(rf"\.(?:{EXT_EJECUTABLE})$")
RE_EXT_CONTENEDOR = re.compile(rf"\.(?:{EXT_CONTENEDOR})$")

RE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
RE_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
RE_ESQUEMA = re.compile(r"^([a-z][a-z0-9+.\-]*):", re.IGNORECASE)
RE_ENLACE_MD = re.compile(r"\[([^\[\]]{1,300})\]\((https?://[^)\s]+)\)", re.IGNORECASE)
# Texto que el lector interpreta como una dirección web.
RE_PARECE_DOMINIO = re.compile(
    r"^(?:https?://\S+|www\.\S+|"
    r"(?:[\w-]+\.)+(?:com|net|org|info|gob|gov|app|io|[a-z]{2})(?:/\S*)?)$",
    re.IGNORECASE,
)

RE_DATO_SENSIBLE = re.compile(
    r"\b(contraseñas?|clave (?:dinámica|de acceso|secreta)|passwords?|"
    r"passcode|tarjetas?|credit card|card number|cvv|cvc|dni|nif|iban|"
    r"pin|código de verificación|security code|social security|"
    r"frase semilla|seed phrase|recovery phrase)\b"
)
RE_PETICION = re.compile(
    r"\b(introdu[cz]\w*|ingres[ae]\w*|verifi\w+|confirm\w*|envíe\w*|"
    r"envia\w*|envíanos|facilit\w+|proporcion\w+|actuali[cz]\w+|"
    r"necesitamos|indíque\w*|responda con|valid[ae]\w*|enter|provide|"
    r"submit|update|send us|reply with|we need)\b"
)
RE_NEGACION = re.compile(
    r"\b(nunca|jamás|never|no (?:le|te|les|os)? ?(?:ped|solicit)\w+|"
    r"no (?:comparta|compartas|facilite|facilites|envíe|envíes)|"
    r"do not|don't|will not|won't)\b"
)


# ---------------------------------------------------------------------------
# Utilidades de dominios
# ---------------------------------------------------------------------------

def limpiar_control(texto: str) -> str:
    """Quita caracteres de control e invisibles (evita engañar al terminal)."""
    return "".join(
        c for c in texto if unicodedata.category(c) not in ("Cc", "Cf", "Cs")
    )


def dominio_registrable(host: str) -> str:
    """
    Parte del dominio que alguien ha registrado de verdad:
    'login.banco.com.co' -> 'banco.com.co'.
    """
    partes = host.strip(".").split(".")
    if len(partes) <= 2:
        return ".".join(partes)
    plataforma = _plataforma_gratuita(host)
    if plataforma:
        niveles = plataforma.count(".") + 2
    elif len(partes[-1]) == 2 and partes[-2] in SEGUNDO_NIVEL:
        niveles = 3
    else:
        niveles = 2
    return ".".join(partes[-niveles:])


def _plataforma_gratuita(host: str) -> str:
    """Plataforma de alojamiento a la que pertenece el host, o ''."""
    partes = host.split(".")
    for i in range(1, len(partes) - 1):
        sufijo = ".".join(partes[i:])
        if sufijo in ALOJAMIENTO_GRATUITO:
            return sufijo
        # blogspot usa muchos países: blogspot.es, blogspot.com.co...
        if partes[i] == "blogspot":
            return sufijo
    return ""


def _es_restringido(host: str) -> bool:
    partes = host.split(".")
    # Provincias de Canadá: gov.on.ca, gov.bc.ca
    if re.search(r"(?:^|\.)gov\.[a-z]{2}\.ca$", host):
        return True
    return partes[-1] in SUFIJOS_RESTRINGIDOS or (
        len(partes) >= 3
        and len(partes[-1]) == 2
        and partes[-2] in SUFIJOS_RESTRINGIDOS
    )


def _decodificar_idn(host: str) -> str:
    """Convierte 'xn--...' en los caracteres que ve el usuario."""
    partes = []
    for parte in host.split("."):
        if parte.startswith("xn--"):
            try:
                parte = parte[4:].encode("ascii").decode("punycode").lower()
            except (UnicodeError, ValueError):
                pass
        partes.append(parte)
    return ".".join(partes)


def _alfabetos(texto: str) -> set:
    return {
        unicodedata.name(c, "OTRO").split()[0] for c in texto if c.isalpha()
    }


def _a_latino(texto: str) -> str:
    """Sustituye homógrafos y quita acentos: 'раypál' -> 'paypal'."""
    texto = "".join(HOMOGRAFOS.get(c, c) for c in texto)
    return "".join(
        c for c in unicodedata.normalize("NFKD", texto)
        if not unicodedata.combining(c)
    )


def _sin_sustituciones(texto: str) -> str:
    for falso, real in SUSTITUCIONES:
        texto = texto.replace(falso, real)
    return texto


def _a_una_edicion(a: str, b: str) -> bool:
    """True si a y b difieren en una letra añadida, quitada o cambiada,
    o en dos letras contiguas intercambiadas."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1:] == b[i + 1:] or (
            a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]
        )
    if len(a) < len(b):
        a, b = b, a
    return a[i + 1:] == b[i:]


def _imita_marca(palabra: str) -> str:
    """Marca que la palabra imita sin escribirla igual, o ''."""
    if palabra in MARCAS_OFICIALES or palabra in PALABRAS_NORMALES:
        return ""
    latino = _a_latino(palabra)
    for candidata in (latino, _sin_sustituciones(latino)):
        # Con marcas muy cortas, "ups" o "dhl", hay demasiadas coincidencias.
        if candidata != palabra and candidata in MARCAS_OFICIALES \
                and len(candidata) >= 5:
            return candidata
    for marca in MARCAS_OFICIALES:
        if len(marca) >= 6 and marca not in MARCAS_AMBIGUAS \
                and _a_una_edicion(latino, marca):
            return marca
    return ""


def _analizar_marca(host: str) -> tuple:
    """Devuelve (motivo, puntos) si el host usa o imita una marca conocida."""
    registrado = dominio_registrable(host)
    if registrado in DOMINIOS_OFICIALES or _es_restringido(host):
        return "", 0

    # Se mira sólo lo que elige el dueño, no el sufijo ni la plataforma.
    plataforma = _plataforma_gratuita(host)
    sufijo = plataforma or registrado.split(".", 1)[-1]
    propio = host[: -len(sufijo) - 1] if host.endswith("." + sufijo) else host
    palabras = [p for p in re.split(r"[.\-_]", propio) if p]
    gancho = any(p in PALABRAS_GANCHO for p in palabras)
    etiqueta = registrado.split(".", 1)[0]

    for marca in MARCAS_OFICIALES:
        exacta = marca in palabras
        ambigua = marca in MARCAS_AMBIGUAS
        # Dentro de otra palabra sólo cuentan marcas largas e inconfundibles.
        contenida = len(marca) >= 6 and not ambigua and any(
            marca in p and p not in PALABRAS_NORMALES
            and "multicloud" not in p for p in palabras
        )
        if not exacta and not contenida:
            continue
        tld = sufijo.rsplit(".", 1)[-1]
        if etiqueta == marca and not plataforma and len(tld) == 2 \
                and tld not in TLDS_SOSPECHOSOS:
            # Puede ser la web nacional de la marca (marca.pe): no se acusa.
            return (f"Usa el nombre '{marca}', pero {registrado} no está en "
                    "la lista de dominios oficiales conocidos"), 1
        if ambigua and not gancho:
            return f"Contiene '{marca}', nombre de una marca suplantada", 1
        return f"Marca '{marca}' usada fuera de su dominio oficial", 4

    for palabra in palabras:
        marca = _imita_marca(palabra)
        if marca:
            return f"'{palabra}' imita el nombre de '{marca}'", 4
    return "", 0


def _ip_del_host(host: str):
    """IP que representa el host, también en decimal, octal o hexadecimal."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    partes = host.rstrip(".").split(".")
    if len(partes) > 4:
        return None
    numeros = []
    for parte in partes:
        try:
            if re.fullmatch(r"0x[0-9a-f]*", parte):
                numeros.append(int(parte[2:] or "0", 16))
            elif re.fullmatch(r"0[0-7]+", parte):
                numeros.append(int(parte, 8))
            elif re.fullmatch(r"[0-9]+", parte, re.ASCII):
                numeros.append(int(parte))
            else:
                return None
        except ValueError:
            return None
    # Igual que los navegadores: el último número rellena los bytes que faltan.
    if any(n > 255 for n in numeros[:-1]):
        return None
    if numeros[-1] >= 256 ** (5 - len(numeros)):
        return None
    valor = numeros[-1]
    for i, n in enumerate(numeros[:-1]):
        valor += n * 256 ** (3 - i)
    return ipaddress.IPv4Address(valor)


# ---------------------------------------------------------------------------
# Análisis de URLs
# ---------------------------------------------------------------------------

def rearmar_url(url: str) -> str:
    """Admite URLs 'desarmadas' de informes: hxxps://banco[.]com"""
    url = re.sub(r"^hxxp", "http", url.strip(), flags=re.IGNORECASE)
    return re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", url, flags=re.IGNORECASE)


def analizar_url(url: str, _profundidad: int = 0) -> dict:
    """
    Devuelve un diccionario con la URL, una lista de motivos detectados
    y una puntuación de riesgo (0 = sin indicios, >5 = sospechoso).
    """
    motivos = []
    puntos = 0
    original = limpiar_control(url.strip())
    url_limpia = rearmar_url(original)

    esquema = RE_ESQUEMA.match(url_limpia)
    if esquema and esquema.group(1).lower() in ("data", "javascript", "vbscript"):
        return {
            "url": original,
            "motivos": [f"Enlace '{esquema.group(1).lower()}:' que ejecuta "
                        "contenido en vez de abrir una web"],
            "puntos": 6,
        }

    con_esquema = "://" in url_limpia.split("?", 1)[0]
    normalizada = url_limpia if con_esquema else "http://" + url_limpia
    # Los navegadores tratan '\' como '/', y los atacantes lo aprovechan.
    normalizada = normalizada.replace("\\", "/")
    try:
        parsed = urlsplit(normalizada)
        host = (parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        host = ""
    if not host:
        return {"url": original, "motivos": ["URL no válida"], "puntos": 1}

    host = _decodificar_idn(unicodedata.normalize("NFKC", unquote(host)))
    ruta = unquote(parsed.path or "").lower()

    # 1) HTTP sin cifrar (sólo si la URL lo dice expresamente)
    if con_esquema and parsed.scheme.lower() == "http":
        motivos.append("Usa HTTP sin cifrar (sin candado)")
        puntos += 1

    # 2) Usuario antes de '@': el navegador ignora todo lo anterior
    if "@" in parsed.netloc:
        motivos.append(f"Contiene '@' antes del dominio: el destino real es {host}")
        puntos += 4

    # 3) IP en lugar de dominio
    ip = _ip_del_host(host)
    if ip is not None:
        if str(ip) != host:
            motivos.append(f"IP camuflada: {host} equivale a {ip}")
            puntos += 5
        elif ip.is_private or ip.is_loopback:
            motivos.append(f"Dirección de red local ({ip})")
        else:
            motivos.append(f"La URL apunta a una IP literal ({ip})")
            puntos += 3
    else:
        nuevos, suma = _analizar_dominio(host)
        motivos += nuevos
        puntos += suma

    # 4) Marca en la ruta de una web ajena, junto a una palabra gancho
    registrado = dominio_registrable(host)
    if registrado not in DOMINIOS_OFICIALES and not _es_restringido(host):
        en_ruta = set(re.split(r"[^\w]+|_", ruta))
        marcas = sorted(en_ruta & MARCAS_SUPLANTADAS)
        if marcas and en_ruta & PALABRAS_GANCHO:
            motivos.append(f"Marca '{marcas[0]}' en la ruta de una web ajena")
            puntos += 2

    # 5) URL anormalmente larga
    if len(url_limpia) > 150:
        motivos.append(f"URL muy larga ({len(url_limpia)} caracteres)")
        puntos += 1

    # 6) Descargas peligrosas
    if RE_DOBLE_EXT.search(ruta):
        motivos.append("Doble extensión en el archivo (aparenta ser un documento)")
        puntos += 4
    elif RE_EXT_EJECUTABLE.search(ruta):
        motivos.append("Descarga un archivo que puede ejecutar código")
        puntos += 1

    # 7) Otra URL dentro de los parámetros (redirección)
    if _profundidad < 2:
        interna = re.search(r"[=/](https?(?::|%3a)(?:/|%2f){2}[^&\s]+)",
                            (parsed.path or "") + "?" + parsed.query,
                            re.IGNORECASE)
        if interna:
            destino = unquote(interna.group(1))
            r = analizar_url(destino, _profundidad + 1)
            if r["puntos"] >= 3:
                motivos.append(f"Redirige a una URL sospechosa: {destino}")
                motivos += [f"  · {m}" for m in r["motivos"]]
                puntos += r["puntos"]

    return {"url": original, "motivos": motivos, "puntos": puntos}


def _analizar_dominio(host: str) -> tuple:
    """Indicios que dependen sólo del nombre de dominio."""
    motivos = []
    puntos = 0
    partes = host.split(".")
    registrado = dominio_registrable(host)
    if host in ALOJAMIENTO_POR_RUTA:
        return [f"Contenido publicado por terceros en {host}"], 2
    if registrado in DOMINIOS_OFICIALES and registrado not in ACORTADORES:
        return motivos, puntos

    motivo, suma = _analizar_marca(host)
    if motivo:
        motivos.append(motivo)
        puntos += suma

    # Letras de otros alfabetos mezcladas para parecer latinas
    for parte in partes:
        if parte.isascii():
            continue
        alfabetos = _alfabetos(parte)
        dudosas = sorted({c for c in parte if c in HOMOGRAFOS})
        mezcla = "LATIN" in alfabetos and alfabetos & {"CYRILLIC", "GREEK"}
        disfraz = "LATIN" not in alfabetos and partes[-1].isascii() \
            and _a_latino(parte).isascii()
        if dudosas and (mezcla or disfraz):
            ejemplos = ", ".join(f"'{c}' parece '{HOMOGRAFOS[c]}'" for c in dudosas)
            motivos.append(f"Letras de otro alfabeto que imitan latinas: {ejemplos}")
            puntos += 4
            break

    if partes[-1] in TLDS_SOSPECHOSOS and registrado not in ACORTADORES:
        motivos.append(f"TLD frecuentemente abusado: .{partes[-1]}")
        puntos += 2

    if registrado in ACORTADORES:
        motivos.append(f"Servicio acortador ({registrado}): destino oculto")
        puntos += 2

    plataforma = _plataforma_gratuita(host)
    if plataforma:
        motivos.append(f"Página en alojamiento gratuito ({plataforma}): "
                       "cualquiera puede publicar ahí")
        puntos += 2

    if _es_restringido(host):
        return motivos, puntos

    # Palabras de trámite en el nombre registrado, no en un subdominio:
    # "login.empresa.com" es normal, "empresa-login.com" no tanto.
    etiqueta = registrado.split(".", 1)[0]
    ganchos = [p for p in re.split(r"[-_]", etiqueta) if p in PALABRAS_GANCHO]
    if plataforma or partes[-1] in TLDS_SOSPECHOSOS or "-" in etiqueta:
        ganchos += [r for r in RAICES_GANCHO
                    if r in etiqueta and not any(r in g for g in ganchos)]
    else:
        ganchos = []
    if ganchos:
        motivos.append(f"El dominio usa palabras gancho: {', '.join(ganchos)}")
        puntos += min(2, len(ganchos))

    # Un dominio conocido usado como subdominio: www.banco.com.malo.net
    if not plataforma:
        previo = host[: -len(registrado)].strip(".").split(".")
        if any(p in ("com", "net", "org", "gob", "gov") for p in previo[1:]):
            motivos.append(f"Aparenta ser otro dominio, pero es de {registrado}")
            puntos += 3

    if len(partes) >= 6:
        motivos.append(f"Demasiados subdominios ({len(partes)} niveles)")
        puntos += 1

    if etiqueta.count("-") >= 3:
        motivos.append(f"Dominio con muchos guiones ({etiqueta.count('-')})")
        puntos += 1

    return motivos, puntos


# ---------------------------------------------------------------------------
# Análisis de correos
# ---------------------------------------------------------------------------

class _LectorHTML(HTMLParser):
    """Extrae el texto visible, los enlaces y los formularios de un HTML."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.texto = []
        self.enlaces = []        # (destino, texto visible)
        self.formularios = 0
        self._destino = None
        self._visible = []
        self._ocultar = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._ocultar += 1
        elif tag == "a":
            self._cerrar_enlace()
            self._destino = (dict(attrs).get("href") or "").strip()
        elif tag == "form":
            self.formularios += 1
        elif tag in ("p", "br", "div", "tr", "li", "td", "h1", "h2", "h3"):
            self.texto.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._ocultar = max(0, self._ocultar - 1)
        elif tag == "a":
            self._cerrar_enlace()

    def handle_data(self, data):
        if self._ocultar:
            return
        self.texto.append(data)
        if self._destino is not None:
            self._visible.append(data)

    def _cerrar_enlace(self):
        if self._destino:
            visible = " ".join("".join(self._visible).split())
            self.enlaces.append((self._destino, visible))
        self._destino = None
        self._visible = []

    def close(self):
        super().close()
        self._cerrar_enlace()


def _decodificar(datos: bytes, declarado) -> str:
    for codificacion in ("utf-8", declarado):
        try:
            if codificacion:
                return datos.decode(codificacion)
        except (LookupError, UnicodeError):
            continue
    return datos.decode("latin-1")


def _cabeceras(mensaje, *nombres) -> list:
    """Valores ya decodificados de las cabeceras con esos nombres."""
    valores = []
    for nombre, valor in mensaje.raw_items():
        if nombre.lower() not in nombres:
            continue
        crudo = str(valor).encode("utf-8", "surrogateescape")
        texto = " ".join(_decodificar(crudo, None).split())
        try:
            texto = str(make_header(decode_header(texto)))
        except (LookupError, UnicodeError, ValueError):
            pass
        valores.append(limpiar_control(texto))
    return valores


def _leer_correo(contenido) -> dict:
    """Separa cabeceras, texto, enlaces y adjuntos de un correo."""
    if isinstance(contenido, str):
        contenido = contenido.encode("utf-8", "surrogateescape")
    contenido = contenido.lstrip(b"\xef\xbb\xbf\r\n\t ")
    datos = {"mensaje": None, "texto": "", "enlaces": [], "adjuntos": [],
             "formularios": 0}

    # Un texto pegado sin cabeceras es todo cuerpo.
    if not re.match(rb"(?:from|de|to|para|subject|asunto|date|fecha|received|"
                    rb"return-path|delivered-to|reply-to|mime-version|"
                    rb"message-id|authentication-results|received-spf|"
                    rb"dkim-signature|content-type|arc-[a-z-]+|x-[a-z-]+)\s*:",
                    contenido, re.IGNORECASE):
        partes = [("text/plain", _decodificar(contenido, None))]
        if re.search(r"<(?:html|body|a\s|div|p)\b", partes[0][1], re.IGNORECASE):
            partes = [("text/html", partes[0][1])]
    else:
        mensaje = message_from_bytes(contenido)
        datos["mensaje"] = mensaje
        partes = []
        for parte in mensaje.walk():
            if parte.is_multipart():
                continue
            try:
                nombre = parte.get_filename()
            except (LookupError, UnicodeError, ValueError):
                nombre = None
            if nombre:
                try:
                    nombre = str(make_header(decode_header(nombre)))
                except (LookupError, UnicodeError, ValueError):
                    pass
                datos["adjuntos"].append(limpiar_control(nombre))
                continue
            tipo = parte.get_content_type()
            if tipo in ("text/plain", "text/html"):
                cuerpo = parte.get_payload(decode=True) or b""
                texto = _decodificar(cuerpo, parte.get_content_charset())
                if tipo == "text/plain" and re.search(
                        r"<a\s[^>]*href", texto, re.IGNORECASE):
                    tipo = "text/html"
                partes.append((tipo, texto))

    textos = []
    for tipo, texto in partes:
        if tipo == "text/html":
            lector = _LectorHTML()
            try:
                lector.feed(texto)
                lector.close()
            except (AssertionError, NotImplementedError, AttributeError):
                pass  # HTML roto: se aprovecha lo leído hasta ahí
            texto = "".join(lector.texto)
            datos["enlaces"] += lector.enlaces
            datos["formularios"] += lector.formularios
        for visible, destino in RE_ENLACE_MD.findall(texto):
            datos["enlaces"].append((destino, visible))
        for encontrada in RE_URL.findall(RE_ENLACE_MD.sub(" ", texto)):
            encontrada = encontrada.rstrip(".,;:!?*_]}")
            if encontrada.endswith(")") and "(" not in encontrada:
                encontrada = encontrada.rstrip(").,;:")
            datos["enlaces"].append((encontrada, ""))
        textos.append(texto)
    datos["texto"] = "\n".join(textos)
    return datos


def _host_de(url: str) -> str:
    url = rearmar_url(url).replace("\\", "/")
    try:
        host = urlsplit(url if "://" in url else "http://" + url).hostname or ""
    except ValueError:
        return ""
    return _decodificar_idn(host.rstrip(".").lower())


def _dominio_de_correo(direccion: str) -> str:
    return direccion.rsplit("@", 1)[-1].lower() if "@" in direccion else ""


def _analizar_autenticacion(mensaje) -> tuple:
    """Lee SPF, DKIM y DMARC de las cabeceras que añadió tu servidor."""
    motivos = []
    puntos = 0
    # Sólo la primera es de fiar: las de abajo pudo escribirlas el atacante.
    resultados = " ".join(_cabeceras(mensaje, "authentication-results")[:1]).lower()
    estado = {}
    for prueba in ("spf", "dkim", "dmarc"):
        valores = re.findall(rf"\b{prueba}\s*=\s*([a-z]+)", resultados)
        if valores:
            # Puede haber varias firmas DKIM: basta con que una sea válida.
            estado[prueba] = "pass" if "pass" in valores else valores[0]
    if "spf" not in estado:
        recibido = _cabeceras(mensaje, "received-spf")[:1]
        if recibido and recibido[0]:
            estado["spf"] = re.split(r"[\s(;]", recibido[0].lower(), maxsplit=1)[0]

    explicacion = {
        "spf": ("el servidor de envío no está autorizado", 2),
        "dkim": ("la firma no es válida", 1),
        "dmarc": ("el dominio del remitente no está verificado", 3),
    }
    for prueba, valor in estado.items():
        if valor in ("fail", "softfail", "permerror"):
            texto, peso = explicacion[prueba]
            motivos.append(f"{prueba.upper()} = {valor}: {texto}")
            puntos += peso if valor == "fail" else 1
    if estado and not motivos:
        resumen = ", ".join(f"{k.upper()} {v}" for k, v in estado.items())
        motivos.append(f"Autenticación: {resumen} (no garantiza que sea legítimo)")
    return motivos, puntos


def _analizar_remitente(mensaje) -> tuple:
    """Devuelve (remitente, motivos, puntos) a partir de las cabeceras."""
    motivos = []
    puntos = 0
    pares = getaddresses(_cabeceras(mensaje, "from", "de")[:1])
    nombre, direccion = next(((n, d) for n, d in pares if "@" in d), ("", ""))
    if not direccion:
        return "", motivos, puntos
    dominio = _decodificar_idn(_dominio_de_correo(direccion))
    registrado = dominio_registrable(dominio)

    de_dominio, suma = _analizar_dominio(dominio)
    if suma >= 3:
        motivos.append(f"Dominio del remitente sospechoso ({dominio})")
        motivos += [f"  · {m}" for m in de_dominio]
        puntos += suma

    # Nombre visible de una marca con una dirección ajena
    if registrado not in DOMINIOS_OFICIALES and not _es_restringido(dominio):
        palabras = set(re.split(r"[^\w]+", _a_latino(nombre.lower())))
        marcas = sorted(palabras & (MARCAS_SUPLANTADAS - MARCAS_AMBIGUAS))
        if marcas and marcas[0] != registrado.split(".")[0]:
            motivos.append(f"Se presenta como '{marcas[0]}' pero escribe "
                           f"desde {dominio}")
            puntos += 4

    # El nombre visible muestra otra dirección de correo
    en_nombre = RE_EMAIL.findall(nombre)
    if en_nombre and dominio_registrable(
            _dominio_de_correo(en_nombre[0])) != registrado:
        motivos.append(f"El nombre visible muestra otro correo ({en_nombre[0]})")
        puntos += 4

    respuestas = getaddresses(_cabeceras(mensaje, "reply-to")[:1])
    responder = next((d for _, d in respuestas if "@" in d), "")
    if responder and dominio_registrable(
            _dominio_de_correo(responder)) != registrado:
        motivos.append(f"Las respuestas van a otro dominio ({responder})")
        puntos += 2
    return direccion, motivos, puntos


def _contiene(texto: str, frase: str) -> bool:
    return re.search(r"(?<!\w)" + re.escape(frase), texto) is not None


def analizar_email(texto) -> dict:
    """
    Analiza un correo: texto pegado (str) o el contenido de un .eml (bytes),
    con o sin cabeceras.
    """
    motivos = []
    puntos = 0
    remitente = ""
    correo = _leer_correo(texto)
    asunto = ""

    # 1) Remitente y autenticación
    if correo["mensaje"] is not None:
        remitente, nuevos, suma = _analizar_remitente(correo["mensaje"])
        motivos += nuevos
        puntos += suma
        nuevos, suma = _analizar_autenticacion(correo["mensaje"])
        motivos += nuevos
        puntos += suma
        asunto = " ".join(_cabeceras(correo["mensaje"], "subject", "asunto")[:1])

    cuerpo = unicodedata.normalize("NFC", asunto + "\n" + correo["texto"]).lower()

    # 2) Saludo genérico
    for saludo in sorted(SALUDOS_GENERICOS):
        if _contiene(cuerpo, saludo):
            motivos.append(f"Saludo genérico: '{saludo}'")
            puntos += 1
            break

    # 3) Palabras de urgencia / amenaza
    encontradas = sorted(p for p in PALABRAS_URGENCIA if _contiene(cuerpo, p))
    if encontradas:
        motivos.append(f"Lenguaje de urgencia o gancho: {', '.join(encontradas[:5])}")
        puntos += min(3, len(encontradas))

    # 4) Solicitud de datos sensibles. "Nunca le pediremos su clave" no cuenta.
    for frase in re.split(r"[.!?;]\s|\n\s*\n", cuerpo):
        frase = " ".join(frase.split())
        dato = RE_DATO_SENSIBLE.search(frase)
        if dato and RE_PETICION.search(frase) and not RE_NEGACION.search(frase):
            motivos.append(f"Pide datos sensibles ({dato.group(1)})")
            puntos += 3
            break
    if correo["formularios"]:
        motivos.append("Incluye un formulario dentro del propio correo")
        puntos += 3

    # 5) Enlaces: engaño en el texto visible y análisis de cada destino
    destinos = {}
    engano = False
    for destino, visible in correo["enlaces"]:
        esquema = RE_ESQUEMA.match(destino)
        if esquema and esquema.group(1).lower() in ("mailto", "tel", "cid", "sms"):
            continue
        if destino.startswith(("#", "/")) and not destino.startswith("//"):
            continue
        host = _host_de(destino)
        destinos.setdefault(destino, host)
        if not engano and host and RE_PARECE_DOMINIO.match(visible):
            mostrado = _host_de(visible)
            if mostrado and dominio_registrable(mostrado) != \
                    dominio_registrable(host):
                motivos.append(f"Un enlace muestra '{mostrado}' pero lleva a "
                               f"'{host}'")
                puntos += 4
                engano = True

    dominio_from = _dominio_de_correo(remitente)
    if dominio_from:
        propio = dominio_registrable(dominio_from)
        ajenos = sorted({h for h in destinos.values()
                         if h and dominio_registrable(h) != propio})
        if ajenos:
            motivos.append(f"Hay enlaces a otro dominio que el del remitente: "
                           f"{', '.join(ajenos[:3])}")
            puntos += 1

    analizadas = [analizar_url(d) for d in destinos]
    malas = sorted((r for r in analizadas if r["puntos"] >= 3),
                   key=lambda r: -r["puntos"])
    for r in malas[:5]:
        motivos.append(f"URL sospechosa ({r['puntos']} pts): {r['url']}")
        motivos += [f"  · {m}" for m in r["motivos"]]
    if len(malas) > 5:
        motivos.append(f"Y otras {len(malas) - 5} URLs sospechosas")
    if malas:
        # Cuenta la peor: repetir un enlace no hace peor al correo.
        puntos += malas[0]["puntos"]

    # 6) Adjuntos reales (.eml) o mencionados en el texto
    for nombre in correo["adjuntos"]:
        minusculas = nombre.lower().strip()
        if RE_DOBLE_EXT.search(minusculas):
            motivos.append(f"Adjunto con doble extensión: {nombre}")
            puntos += 5
        elif RE_EXT_EJECUTABLE.search(minusculas):
            motivos.append(f"Adjunto que puede ejecutar código: {nombre}")
            puntos += 4
        elif RE_EXT_CONTENEDOR.search(minusculas):
            motivos.append(f"Adjunto que puede ocultar código: {nombre}")
            puntos += 2
    if not correo["adjuntos"]:
        sin_urls = RE_URL.sub(" ", cuerpo)
        mencion = re.search(
            r"(?<![\w@.-])[\w-]+(?:\.[\w-]+)*\.(?:exe|scr|vbs|bat|cmd|jar|ps1|"
            r"hta|msi|zip|rar|7z|iso|apk)\b", sin_urls)
        if mencion:
            motivos.append(f"Menciona un archivo peligroso: {mencion.group(0)}")
            puntos += 2

    if remitente:
        motivos.insert(0, f"Remitente: {remitente}")
    return {"motivos": motivos, "puntos": puntos}


# ---------------------------------------------------------------------------
# Presentación
# ---------------------------------------------------------------------------

def nombre_nivel(puntos: int) -> str:
    if puntos == 0:
        return "SIN INDICIOS"
    if puntos <= 2:
        return "BAJO"
    if puntos <= 5:
        return "MEDIO"
    return "ALTO"


def nivel_riesgo(puntos: int) -> str:
    return {
        "SIN INDICIOS": "🟢 SIN INDICIOS — no prueba que sea seguro",
        "BAJO": "🟡 BAJO — revisa con calma",
        "MEDIO": "🟠 MEDIO — sospechoso, NO hagas clic",
        "ALTO": "🔴 ALTO — muy probablemente phishing",
    }[nombre_nivel(puntos)]


def mostrar_resultado(titulo: str, resultado: dict):
    print("\n" + "─" * 60)
    print(f"  {limpiar_control(titulo)}")
    print("─" * 60)
    print(f"  Puntuación: {resultado['puntos']}  →  {nivel_riesgo(resultado['puntos'])}")
    if resultado["motivos"]:
        print("  Indicios detectados:")
        for m in resultado["motivos"]:
            vineta = "     " if m.startswith("  ·") else "    • "
            print(vineta + limpiar_control(m))
    else:
        print("  (sin indicios)")
    print("─" * 60)


def _celda_segura(texto: str) -> str:
    """Evita que Excel interprete una celda como fórmula."""
    return "'" + texto if texto[:1] in ("=", "+", "-", "@") else texto


def emitir(resultados: list, formato: str):
    """Escribe una lista de (origen, resultado) en el formato pedido."""
    if formato == "json":
        print(json.dumps(
            [{"origen": o, "puntos": r["puntos"],
              "nivel": nombre_nivel(r["puntos"]), "motivos": r["motivos"]}
             for o, r in resultados],
            ensure_ascii=False, indent=2))
    elif formato == "csv":
        tabla = csv.writer(sys.stdout, lineterminator="\n")
        tabla.writerow(["origen", "puntos", "nivel", "motivos"])
        for o, r in resultados:
            motivos = " | ".join(m.strip(" ·") for m in r["motivos"])
            tabla.writerow([_celda_segura(o), r["puntos"],
                            nombre_nivel(r["puntos"]), _celda_segura(motivos)])
    else:
        for o, r in resultados:
            mostrar_resultado(o, r)


# ---------------------------------------------------------------------------
# Menú principal
# ---------------------------------------------------------------------------

def menu():
    print("""
╔══════════════════════════════════════════╗
║   DETECTOR DE PHISHING (EDUCATIVO)       ║
╚══════════════════════════════════════════╝
  1. Analizar una URL
  2. Analizar un correo (texto pegado)
  3. Analizar un correo desde archivo .txt/.eml
  4. Ver ejemplos de prueba
  0. Salir
""")
    return input("Opción: ").strip()


CORREO_DEMO = """From: Soporte PayPal <soporte@paypaI-seguridad.tk>
Asunto: ¡URGENTE! Su cuenta será suspendida

Estimado cliente,

Hemos detectado actividad sospechosa. Su cuenta será BLOQUEADA en 24h.
Verifique su contraseña inmediatamente haciendo clic aquí:

http://paypa1-secure-login.tk/verify?user=tu

Si no lo hace, perderá el acceso. Necesitamos su número de tarjeta y CVV
para confirmar su identidad.

Atentamente,
Equipo de Seguridad"""


def ejemplo_demo():
    """Muestra un par de ejemplos didácticos."""
    for i, (titulo, url) in enumerate((
        ("URL sospechosa", "http://paypa1-secure-login.tk/verify?user=tu"),
        ("URL legítima", "https://www.paypal.com/signin"),
    ), 1):
        print(f"\n--- EJEMPLO {i}: {titulo} ---")
        mostrar_resultado(url, analizar_url(url))

    print("\n--- EJEMPLO 3: Correo de phishing ---")
    mostrar_resultado("Correo de prueba", analizar_email(CORREO_DEMO))


def leer_pegado() -> str:
    """Lee un correo pegado, que puede tener líneas en blanco."""
    print("Pega el correo. Para terminar, escribe FIN en una línea sola:")
    lineas = []
    while True:
        try:
            linea = input()
        except EOFError:
            break
        if linea.strip() == "FIN":
            break
        lineas.append(linea)
    return "\n".join(lineas)


def interactivo():
    print("=" * 60)
    print("   DETECTOR DE PHISHING — uso educativo")
    print("=" * 60)
    print("   Heurística basada en reglas. No reemplaza a un antivirus.")

    while True:
        try:
            opcion = menu()
        except EOFError:
            break

        if opcion == "0":
            print("¡Hasta luego!")
            break

        elif opcion == "1":
            url = input("URL a analizar: ").strip()
            if url:
                mostrar_resultado(url, analizar_url(url))

        elif opcion == "2":
            texto = leer_pegado()
            if texto.strip():
                mostrar_resultado("Correo pegado", analizar_email(texto))

        elif opcion == "3":
            ruta = input("Ruta del archivo: ").strip().strip('"')
            try:
                contenido = Path(ruta).read_bytes()
            except OSError as error:
                print(f"[!] No se pudo leer el archivo: {error.strerror}")
                continue
            mostrar_resultado(Path(ruta).name, analizar_email(contenido))

        elif opcion == "4":
            ejemplo_demo()

        else:
            print("[!] Opción no válida.")


def crear_parser() -> argparse.ArgumentParser:
    comunes = argparse.ArgumentParser(add_help=False)
    comunes.add_argument("--formato", choices=("texto", "json", "csv"),
                         default="texto", help="formato de salida")
    comunes.add_argument("--umbral", type=int, metavar="N",
                         help="termina con código 1 si algo llega a N puntos")

    parser = argparse.ArgumentParser(
        prog="detector_phishing.py",
        description="Busca indicios de phishing en URLs y correos. "
                    "Sin argumentos abre el menú interactivo.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="orden")
    p = sub.add_parser("url", parents=[comunes], help="analiza una o más URLs")
    p.add_argument("entradas", nargs="+", metavar="URL")
    p = sub.add_parser("correo", parents=[comunes],
                       help="analiza archivos .eml o .txt ('-' = entrada estándar)")
    p.add_argument("entradas", nargs="+", metavar="ARCHIVO")
    p = sub.add_parser("lista", parents=[comunes],
                       help="analiza un archivo con una URL por línea")
    p.add_argument("entradas", nargs=1, metavar="ARCHIVO")
    return parser


def _leer(ruta: str) -> bytes:
    return sys.stdin.buffer.read() if ruta == "-" else Path(ruta).read_bytes()


def main(argv=None) -> int:
    # En consolas de Windows antiguas los emojis no deben romper el programa.
    for salida in (sys.stdout, sys.stderr):
        if hasattr(salida, "reconfigure"):
            salida.reconfigure(errors="replace")

    args = crear_parser().parse_args(argv)
    if not args.orden:
        interactivo()
        return 0

    try:
        if args.orden == "url":
            resultados = [(u, analizar_url(u)) for u in args.entradas]
        elif args.orden == "correo":
            resultados = [(r, analizar_email(_leer(r))) for r in args.entradas]
        else:
            lineas = _decodificar(_leer(args.entradas[0]), None).splitlines()
            urls = [l.strip().lstrip("\ufeff") for l in lineas]
            resultados = [(u, analizar_url(u)) for u in urls
                          if u and not u.startswith("#")]
    except OSError as error:
        print(f"[!] No se pudo leer '{error.filename}': {error.strerror}",
              file=sys.stderr)
        return 2

    emitir(resultados, args.formato)
    if args.umbral is not None and \
            any(r["puntos"] >= args.umbral for _, r in resultados):
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrumpido por el usuario.")
        sys.exit(0)
