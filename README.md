# 📧 Detector de Phishing con Python

[![Pruebas](https://github.com/gurexdev/Detector-Phishing/actions/workflows/pruebas.yml/badge.svg)](https://github.com/gurexdev/Detector-Phishing/actions/workflows/pruebas.yml)

Una herramienta **CLI educativa** escrita en Python que analiza **URLs**
y **correos electrónicos** en busca de indicios típicos de *phishing*,
asignándoles una puntuación de riesgo y explicando qué se ha detectado
y por qué.

> ⚠️ **Aviso**: este detector es **didáctico** y se basa en heurísticas
> (reglas). No reemplaza a un antivirus, a un filtro antispam profesional
> ni al sentido común. Úsalo para aprender qué señales mirar.

---

## 📋 Tabla de contenidos

- [Características](#-características)
- [¿Qué busca?](#-qué-busca)
- [Requisitos](#-requisitos)
- [Instalación](#-instalación)
- [Uso](#-uso)
- [Ejemplo de ejecución](#-ejemplo-de-ejecución)
- [Niveles de riesgo](#-niveles-de-riesgo)
- [¿Cuánto detecta?](#-cuánto-detecta)
- [Limitaciones](#-limitaciones)
- [Próximas mejoras](#-próximas-mejoras)
- [Licencia](#-licencia)

---

## ✨ Características

- 🔗 Análisis de **URLs**: marcas suplantadas o mal escritas (`paypa1`,
  `rnicrosoft`), letras de otros alfabetos, IP camufladas, alojamientos
  gratuitos, acortadores, redirecciones y más.
- ✉️ Análisis de **correos**, incluidos `.eml` con HTML y adjuntos:
  remitente falso, **SPF / DKIM / DMARC**, enlaces que muestran una web y
  llevan a otra, urgencia y petición de datos sensibles.
- 🌎 Marcas globales, de España y de Latinoamérica (Bancolombia, Nequi,
  Mercado Libre, Interbank, BancoEstado…).
- 📊 **Puntuación de riesgo** con la explicación de cada indicio.
- 📂 Menú interactivo, o línea de comandos con listas de URLs y salida
  en **JSON** o **CSV**.
- 🔒 **No se conecta a internet**: nunca visita lo que analiza.
- 🐍 Sin dependencias externas (sólo biblioteca estándar de Python).

---

## 🔍 ¿Qué busca?

### En una URL

| Indicio | ¿Por qué importa? |
|---|---|
| Marca fuera de su dominio | `paypal.seguro-cuenta.tk` no es PayPal. |
| Marca imitada | `paypa1.com`, `gooogle.com` o `rnicrosoft.com`. |
| Letras de otro alfabeto | `раypal.com` (con "р" cirílica) ≠ `paypal.com`. |
| Dominio dentro de otro | `www.banco.com.malo.net` es de `malo.net`. |
| `@` antes del dominio | El navegador ignora lo anterior al `@`. |
| IP literal o camuflada | `http://3232235777/` es `192.168.1.1`. |
| Alojamiento gratuito | Cualquiera publica en `pages.dev` o `weebly.com`. |
| TLDs `.tk .top .xyz .cfd …` | Muy usados en phishing por su bajo coste. |
| Acortadores (`bit.ly`, `t.co`…) | Ocultan el destino real del enlace. |
| Palabras gancho en el dominio | `cuenta-verificar-pago.com`. |
| Redirección | Una web fiable que reenvía a otra sospechosa. |
| Doble extensión (`.pdf.exe`) | Engaño clásico de adjuntos. |
| HTTP sin cifrar | Una web seria que pide credenciales usa HTTPS. |

### En un correo

| Indicio | ¿Por qué importa? |
|---|---|
| Remitente que finge ser una marca | "PayPal" escribiendo desde `aviso@otro.net`. |
| SPF / DKIM / DMARC fallidos | El dominio del remitente no está verificado. |
| Respuestas a otro dominio | Tu contestación acaba en otra persona. |
| Texto del enlace ≠ destino | Pone `paypal.com` pero lleva a otro sitio. |
| Pide contraseña, tarjeta, CVV… | Ninguna entidad seria lo pide por correo. |
| Formulario dentro del correo | Lo que escribas va directo al atacante. |
| Adjuntos peligrosos | `.exe .js .iso .html`, dobles extensiones… |
| Urgencia / amenazas | "Su cuenta será bloqueada en 24h" es presión. |
| Saludo genérico | Tu banco te conoce por tu nombre. |

---

## 📦 Requisitos

- Python **3.8** o superior.
- No requiere dependencias externas (sólo biblioteca estándar).

---

## 🚀 Instalación

```bash
git clone https://github.com/gurexdev/Detector-Phishing.git
cd Detector-Phishing
python detector_phishing.py
```

---

## ▶️ Uso

**Menú interactivo:**

```bash
python detector_phishing.py
```

**Línea de comandos:**

```bash
# Una o varias URLs (también "desarmadas": hxxps://malo[.]com)
python detector_phishing.py url "https://paypa1.com/login"

# Un correo guardado como .eml
python detector_phishing.py correo mensaje.eml

# Un archivo con una URL por línea, exportado a CSV
python detector_phishing.py lista urls.txt --formato csv > informe.csv
```

| Opción | Para qué sirve |
|---|---|
| `--formato texto\|json\|csv` | Formato de salida. |
| `--umbral N` | Termina con código 1 si algo llega a N puntos (para scripts). |

**Desde Python:**

```python
from detector_phishing import analizar_url, analizar_email

analizar_url("https://paypa1.com")
# {'url': 'https://paypa1.com', 'motivos': ["'paypa1' imita el nombre de 'paypal'"], 'puntos': 4}
```

---

## 🖥️ Ejemplo de ejecución

```
$ python detector_phishing.py url "http://paypa1-secure-login.tk/verify?user=tu" https://www.paypal.com/signin

────────────────────────────────────────────────────────────
  http://paypa1-secure-login.tk/verify?user=tu
────────────────────────────────────────────────────────────
  Puntuación: 9  →  🔴 ALTO — muy probablemente phishing
  Indicios detectados:
    • Usa HTTP sin cifrar (sin candado)
    • 'paypa1' imita el nombre de 'paypal'
    • TLD frecuentemente abusado: .tk
    • El dominio usa palabras gancho: secure, login
────────────────────────────────────────────────────────────

────────────────────────────────────────────────────────────
  https://www.paypal.com/signin
────────────────────────────────────────────────────────────
  Puntuación: 0  →  🟢 SIN INDICIOS — no prueba que sea seguro
  (sin indicios)
────────────────────────────────────────────────────────────
```

---

## 🚦 Niveles de riesgo

| Puntos | Nivel | Recomendación |
|:--:|---|---|
| 0      | 🟢 SIN INDICIOS | No prueba que sea seguro. Sigue con cuidado normal. |
| 1–2    | 🟡 BAJO  | Algo llama la atención. Revisa con calma. |
| 3–5    | 🟠 MEDIO | Sospechoso. **No hagas clic** sin verificar. |
| 6+     | 🔴 ALTO  | Muy probablemente phishing. **Bórralo.** |

> La puntuación es orientativa — un correo con 2 puntos puede seguir
> siendo malicioso, y uno con 6 puede ser un boletín mal redactado.

---

## 🎯 ¿Cuánto detecta?

Medido el 25 de diciembre de 2026 con direcciones que **no** se usaron para
ajustar las reglas. "Avisa" significa nivel 🟠 o 🔴.

| | Versión 1 | Versión 2 |
|---|:--:|:--:|
| Avisa en phishing real (94 468 URLs de [OpenPhish](https://openphish.com/)) | 8,2 % | **48,4 %** |
| Avisa en webs populares (20 000 de [CrUX](https://github.com/zakird/crux-top-lists)) | 0,50 % | **0,21 %** |

Es decir: **se le escapa algo más de la mitad**. Muchas webs de phishing usan
un dominio sin nada raro en el nombre, y eso no se ve mirando sólo la URL.
De las webs populares sólo se probó la portada. El análisis de correos tiene
pruebas automáticas, pero no se ha medido con una colección de correos reales.

---

## ⚠️ Limitaciones

- **Basado en reglas** → un atacante que conozca las reglas puede
  esquivarlas. Los detectores reales combinan reglas + *machine learning*
  + *threat intelligence* en tiempo real.
- **No descarga páginas** ni sigue redirecciones; sólo analiza la URL tal
  cual se introduce.
- **SPF / DKIM / DMARC** se leen de las cabeceras que añadió tu servidor de
  correo; no se vuelven a comprobar. Un correo de phishing puede pasarlos.
- Las listas de TLDs, plataformas y marcas son **estáticas** y limitadas:
  una web legítima que cite una marca en su dominio puede dar aviso.
- No detecta phishing dirigido (*spear phishing*) muy bien escrito.

---

## 🛠️ Próximas mejoras

- [x] Lectura de **SPF / DKIM / DMARC** desde cabeceras `.eml`.
- [x] Detección de **typosquatting** (marcas mal escritas).
- [x] Análisis de listas de URLs.
- [x] Exportar informes en JSON / CSV.
- [ ] Resolver redirecciones de acortadores antes de analizar.
- [ ] Consultar **VirusTotal** o **PhishTank** vía API (opcional).
- [ ] Interfaz web ligera.

Para ejecutar las pruebas: `python -m unittest discover -s tests`

---

## 📚 Recursos para profundizar

- [APWG — Anti-Phishing Working Group](https://apwg.org/)
- [PhishTank](https://phishtank.org/)
- [OWASP Phishing Cheat Sheet](https://cheatsheetseries.owasp.org/)
- [URLhaus (abuse.ch)](https://urlhaus.abuse.ch/)
- [INCIBE — Avisos de seguridad](https://www.incibe.es/)

---

## 📄 Licencia

© 2026 CodeGurex. **Todos los derechos reservados.** Puedes descargarlo y usarlo gratis, sin
modificarlo. No puedes modificarlo, copiarlo ni redistribuirlo sin permiso por escrito. Lee la
[licencia completa](LICENSE).

---

## 🙋 Autor

Hecho con ❤️ con fines educativos.
**La mejor defensa contra el phishing sigue siendo un usuario formado.**
