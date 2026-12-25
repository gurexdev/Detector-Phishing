import base64
import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import detector_phishing as d  # noqa: E402


def puntos(url):
    return d.analizar_url(url)["puntos"]


def motivos(resultado):
    return "\n".join(resultado["motivos"])


class Urls(unittest.TestCase):
    def test_legitimas_sin_indicios(self):
        for url in (
            "paypal.com",
            "https://www.paypal.com/signin",
            "https://www.amazon.com.mx/ofertas",
            "https://accounts.google.com/login",
            "https://startups.io",
            "https://pineapple.com",
            "https://medium.com/@ana/articulo",
            "https://tienda.com/?correo=ana@tienda.com",
            "https://login.empresa.com",
            "https://www.santander.gov.co",
            "https://cloud.digitalocean.com",
            "https://españa.es",
            "https://президент.рф",
        ):
            with self.subTest(url=url):
                self.assertEqual(d.analizar_url(url)["motivos"], [])

    def test_sospechosas(self):
        for url in (
            "https://evilpaypal.com",
            "https://paypal.com.cuenta-segura.net",
            "https://paypa1.com",
            "https://rnicrosoft.com",
            "https://gooogle.com",
            "https://faecbook.com",
            "https://bancolombia-clientes.com",
            "https://correos-entrega.com",
            "https://facebook-login.pages.dev",
            "https://paypal.com@malo.net/",
            "https://a.com/factura.pdf.exe",
            "http://3232235777/",
            "http://0x7f.1/",
            "http://93.184.216.34/login",
            "data:text/html,<h1>hola</h1>",
        ):
            with self.subTest(url=url):
                self.assertGreaterEqual(puntos(url), 3)

    def test_homografos_directos_y_en_punycode(self):
        falso = "p\u0430ypal"  # la segunda letra es cirílica
        codificado = "xn--" + falso.encode("punycode").decode()
        for host in (falso, codificado):
            with self.subTest(host=host):
                resultado = d.analizar_url(f"https://{host}.com")
                self.assertGreaterEqual(resultado["puntos"], 6)
                self.assertIn("imita el nombre de 'paypal'", motivos(resultado))

    def test_barra_invertida_no_oculta_el_destino(self):
        self.assertGreaterEqual(puntos("https://malo.tk\\@paypal.com"), 2)

    def test_redireccion(self):
        limpia = "https://www.google.com/url?q=https%3A%2F%2Fwikipedia.org"
        mala = "https://www.google.com/url?q=https%3A%2F%2Fpaypa1.com%2Fx"
        self.assertEqual(puntos(limpia), 0)
        self.assertGreaterEqual(puntos(mala), 3)

    def test_contenido_de_terceros_en_dominios_oficiales(self):
        self.assertEqual(puntos("https://sites.google.com/view/x"), 2)
        self.assertGreaterEqual(puntos("https://cubo.s3.amazonaws.com/x"), 2)

    def test_marca_en_la_ruta(self):
        self.assertEqual(puntos("https://otra.com/paypal/login.php"), 2)
        self.assertEqual(puntos("https://noticias.com/paypal/resultados"), 0)

    def test_url_desarmada(self):
        self.assertEqual(puntos("hxxps://paypa1[.]com"), puntos("https://paypa1.com"))

    def test_entradas_rotas_no_fallan(self):
        for url in ("", "http://", "http://[::1", "http://%zz", "....",
                    "http://a:puerto/", "xn--", "http://xn--\u20ac.com", "@",
                    "http://999.1.2.3", "\x1b[31mhola"):
            with self.subTest(url=url):
                self.assertIsInstance(puntos(url), int)

    def test_dominio_registrable(self):
        for host, esperado in (
            ("login.banco.com.co", "banco.com.co"),
            ("a.b.ejemplo.com", "ejemplo.com"),
            ("mi.tienda.github.io", "tienda.github.io"),
            ("t.co", "t.co"),
        ):
            with self.subTest(host=host):
                self.assertEqual(d.dominio_registrable(host), esperado)


def correo_html(html, cabeceras=""):
    cuerpo = base64.b64encode(html.encode()).decode()
    return (
        "From: Ana <ana@empresa.com>\n" + cabeceras +
        "Subject: Hola\nMIME-Version: 1.0\n"
        "Content-Type: text/html; charset=utf-8\n"
        "Content-Transfer-Encoding: base64\n\n" + cuerpo + "\n"
    ).encode()


class Correos(unittest.TestCase):
    def test_demo_es_alto(self):
        self.assertGreater(d.analizar_email(d.CORREO_DEMO)["puntos"], 5)

    def test_correo_normal(self):
        texto = ("From: Ana <ana@empresa.com>\nSubject: Reunión\n\n"
                 "Hola Luis, nos vemos a las 10.\n\nAgenda: "
                 "https://empresa.com/agenda.")
        self.assertEqual(d.analizar_email(texto)["puntos"], 0)

    def test_aviso_de_seguridad_legitimo(self):
        texto = "Recuerde: nunca le pediremos que confirme su contraseña por correo."
        self.assertNotIn("Pide datos", motivos(d.analizar_email(texto)))

    def test_pide_datos(self):
        texto = "Hola.\n\nConfirme su contraseña respondiendo a este mensaje."
        self.assertIn("Pide datos", motivos(d.analizar_email(texto)))

    def test_enlace_enganoso_en_html_codificado(self):
        r = d.analizar_email(correo_html(
            '<p>Entra</p><a class="b" href="https://malo.net/x">'
            "<b>www.paypal.com</b></a>"))
        self.assertIn("muestra 'www.paypal.com' pero lleva a 'malo.net'", motivos(r))

    def test_enlace_html_coherente(self):
        r = d.analizar_email(correo_html(
            '<a href="https://empresa.com/x/">https://www.empresa.com/x</a>'))
        self.assertEqual(r["puntos"], 0)

    def test_autenticacion(self):
        falla = ("Authentication-Results: mx.a.com; spf=fail; dkim=none; "
                 "dmarc=fail\n")
        texto = motivos(d.analizar_email(correo_html("hola", falla)))
        self.assertIn("SPF = fail", texto)
        self.assertIn("DMARC = fail", texto)

    def test_autenticacion_solo_confia_en_la_primera(self):
        cabeceras = ("Authentication-Results: mx.a.com; dmarc=fail\n"
                     "Authentication-Results: falso.com; dmarc=pass\n")
        self.assertIn("DMARC = fail",
                      motivos(d.analizar_email(correo_html("hola", cabeceras))))

    def test_remitente_que_finge(self):
        for origen in ("PayPal <aviso@otro.net>",
                       '"ana@banco.com" <aviso@otro.net>',
                       "=?utf-8?b?UGF5UGFs?= <aviso@otro.net>"):
            with self.subTest(origen=origen):
                r = d.analizar_email(f"From: {origen}\n\nhola")
                self.assertGreaterEqual(r["puntos"], 4)

    def test_responder_a_otro_dominio(self):
        r = d.analizar_email(
            "From: a@empresa.com\nReply-To: b@otro.net\n\nhola")
        self.assertIn("respuestas van a otro dominio", motivos(r))

    def test_adjunto_real(self):
        r = d.analizar_email(
            'From: a@b.com\nMIME-Version: 1.0\nContent-Type: multipart/mixed; '
            'boundary="x"\n\n--x\nContent-Type: text/plain\n\nhola\n--x\n'
            'Content-Type: application/pdf; name="factura.pdf.exe"\n'
            'Content-Disposition: attachment; filename="factura.pdf.exe"\n\n'
            'a\n--x--\n')
        self.assertIn("doble extensión", motivos(r))

    def test_entradas_rotas_no_fallan(self):
        for dato in ("", "From:", b"\xff\xfe\x00", "<a href=", "<p><![x",
                     b"From: =?zz?b?!!?= <a@b.c>\n\n\xe1",
                     "From: a@b.c\nContent-Type: text/html; charset=nada\n\n<p>x"):
            with self.subTest(dato=dato):
                self.assertIsInstance(d.analizar_email(dato)["puntos"], int)


class LineaDeComandos(unittest.TestCase):
    def ejecutar(self, *args):
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida), \
                contextlib.redirect_stderr(io.StringIO()):
            codigo = d.main(list(args))
        return codigo, salida.getvalue()

    def test_json_y_umbral(self):
        codigo, salida = self.ejecutar(
            "url", "https://paypa1.com", "--formato", "json", "--umbral", "3")
        self.assertEqual(codigo, 1)
        self.assertEqual(json.loads(salida)[0]["nivel"], "MEDIO")

    def test_lista_csv(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta, "urls.txt")
            ruta.write_text("# nota\nhttps://paypal.com\n\n=1+1\n", encoding="utf-8")
            codigo, salida = self.ejecutar("lista", str(ruta), "--formato", "csv")
        filas = list(csv.reader(io.StringIO(salida)))
        self.assertEqual(codigo, 0)
        self.assertEqual(filas[1][:3], ["https://paypal.com", "0", "SIN INDICIOS"])
        self.assertEqual(filas[2][0], "'=1+1")

    def test_archivo_inexistente(self):
        self.assertEqual(self.ejecutar("correo", "no-existe.eml")[0], 2)


if __name__ == "__main__":
    unittest.main()
