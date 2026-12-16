// Genera un .key y un .req de referencia usando las clases internas de Certifica,
// sin su interfaz gráfica. Solo para crear fixtures de prueba con datos ficticios.
//
// No incluye código del SAT: carga reference/Certifica.jar en tiempo de ejecución
// y llama por reflexión a sus clases (nombres ofuscados de la versión V 4.10):
//   mx.a.a.a.c  CGeneracionLlave   par RSA
//   mx.a.a.a.a  CDatosContrib      datos del contribuyente
//   mx.a.a.a.h  CRequerimiento     variante "SELLO" (CSD)
//   mx.a.a.a.d  CLlavePrivada      .key cifrado
// El armado de RFC/CURP con " / " replica lo que hace la pantalla de Certifica
// (mx.sat.gob.b.f), documentado en docs/formato-sat.md.
//
// Uso (desde la raíz del repo):
//   javac -d /tmp/ref tools/referencia/GenerarReferencia.java
//   java -cp /tmp/ref:reference/Certifica.jar GenerarReferencia \
//        <salida-sin-extension> <RFC> <CURP> <nombre> <sucursal> <contraseña> [RFC_RL] [CURP_RL]

import java.io.FileOutputStream;
import java.io.OutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.security.SecureRandom;

public class GenerarReferencia {
    public static void main(String[] args) throws Exception {
        if (args.length != 6 && args.length != 8) {
            System.err.println("uso: <salida> <RFC> <CURP> <nombre> <sucursal> <contraseña> [RFC_RL CURP_RL]");
            System.exit(2);
        }
        String salida = args[0], rfc = args[1], curp = args[2], nombre = args[3],
               sucursal = args[4], contrasena = args[5];
        String rfcRL = args.length == 8 ? args[6] : null;
        String curpRL = args.length == 8 ? args[7] : null;

        // Mismo armado que la pantalla de Certifica.
        String uid, serial;
        if (rfcRL != null && !rfcRL.isEmpty()) {
            uid = rfc + " / " + rfcRL;
            serial = rfc.length() == 12 ? " / " + curpRL : curp + " / " + curpRL;
        } else {
            uid = rfc;
            serial = curp;
        }

        // Semilla: Certifica la llena moviendo el ratón; su LARGO (2048) fija el tamaño
        // de llave y las iteraciones de PBKDF2.
        byte[] semilla = new byte[2048];
        new SecureRandom().nextBytes(semilla);

        Class<?> cGen = Class.forName("mx.a.a.a.c");
        Object llaves = cGen.getConstructor().newInstance();
        cGen.getMethod("a", byte[].class).invoke(llaves, (Object) semilla);

        Class<?> cDatos = Class.forName("mx.a.a.a.a");
        Object datos = cDatos.getConstructor().newInstance();
        cDatos.getMethod("a", String.class).invoke(datos, uid);
        cDatos.getMethod("b", String.class).invoke(datos, serial);
        cDatos.getMethod("c", String.class).invoke(datos, uid);
        cDatos.getMethod("d", String.class).invoke(datos, nombre);
        cDatos.getMethod("e", String.class).invoke(datos, sucursal);

        Class<?> cReq = Class.forName("mx.a.a.a.h");
        Object req = cReq.getConstructor().newInstance();
        Method genReq = cReq.getMethod("a", cGen, cDatos, OutputStream.class);
        try (OutputStream out = new FileOutputStream(salida + ".req")) {
            genReq.invoke(req, llaves, datos, out);
        }

        Class<?> cKey = Class.forName("mx.a.a.a.d");
        int modo = cKey.getField("a").getInt(null);
        Constructor<?> ctor = cKey.getConstructor(int.class);
        Object key = ctor.newInstance(modo);
        Method genKey = cKey.getMethod("a", cGen, String.class, OutputStream.class);
        try (OutputStream out = new FileOutputStream(salida + ".key")) {
            genKey.invoke(key, llaves, contrasena, out);
        }

        System.out.println("modo de cifrado = " + modo + ", file.encoding = "
                + System.getProperty("file.encoding"));
        System.out.println("generados " + salida + ".req y " + salida + ".key");
    }
}
