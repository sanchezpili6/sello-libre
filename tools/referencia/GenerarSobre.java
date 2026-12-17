// Genera un .sdg (solicitud ensobretada) de referencia con las clases internas de
// Certifica, sin su interfaz. Solo para fixtures de prueba con datos ficticios.
//
// Igual que GenerarReferencia.java: no incluye código del SAT, carga
// reference/Certifica.jar en tiempo de ejecución y llama por reflexión a:
//   mx.a.a.a.a.a  certificado (a(int formato, InputStream); formato 1 = DER, 0 = PEM)
//   mx.a.a.a.a.c  llave privada (a(InputStream, byte[] contraseña))
//   mx.a.a.a.i    CSolicitudSellos: ZIP de los .req + CMS SignedData firmado
// El nombre de la entrada del ZIP lo arma la pantalla de Certifica (mx.sat.gob.b.f):
//   CSD_<sucursal>_<RFC>_<fecha>_<hora>s.req
//
// Uso (desde la raíz del repo):
//   javac -d /tmp/ref tools/referencia/GenerarSobre.java
//   java -cp /tmp/ref:reference/Certifica.jar GenerarSobre \
//        <salida.sdg> <efirma.cer> <efirma.key> <contraseña> <nombre-en-zip> <archivo.req> [<nombre> <archivo>]...

import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;

public class GenerarSobre {
    public static void main(String[] args) throws Exception {
        if (args.length < 6 || (args.length - 4) % 2 != 0) {
            System.err.println("uso: <salida.sdg> <efirma.cer> <efirma.key> <contraseña> <nombre> <archivo.req> [...]");
            System.exit(2);
        }
        // Certifica registra BouncyCastle al arrancar su interfaz; aquí hay que hacerlo a mano.
        java.security.Security.addProvider((java.security.Provider)
            Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider").getConstructor().newInstance());

        byte[] cer = Files.readAllBytes(Paths.get(args[1]));
        byte[] key = Files.readAllBytes(Paths.get(args[2]));

        Class<?> cCert = Class.forName("mx.a.a.a.a.a");
        Object cert = cCert.getConstructor().newInstance();
        int formato = (cer[0] & 0xff) == 48 ? 1 : 0; // igual que la pantalla de Certifica
        cCert.getMethod("a", int.class, InputStream.class).invoke(cert, formato, new ByteArrayInputStream(cer));

        Class<?> cLlave = Class.forName("mx.a.a.a.a.c");
        Object llave = cLlave.getConstructor().newInstance();
        cLlave.getMethod("a", InputStream.class, byte[].class)
              .invoke(llave, new ByteArrayInputStream(key), args[3].getBytes());

        boolean corresponde = (Boolean) cLlave.getMethod("a", cCert).invoke(llave, cert);
        if (!corresponde) throw new IllegalStateException("la llave no corresponde al certificado");

        HashMap<String, InputStream> reqs = new HashMap<>();
        for (int i = 4; i < args.length; i += 2) {
            reqs.put(args[i], new FileInputStream(args[i + 1]));
        }

        Class<?> cSol = Class.forName("mx.a.a.a.i");
        Object sol = cSol.getConstructor().newInstance();
        try (OutputStream out = new FileOutputStream(args[0])) {
            cSol.getMethod("a", cCert, cLlave, HashMap.class, OutputStream.class).invoke(sol, cert, llave, reqs, out);
        }
        System.out.println("generado " + args[0] + " con " + reqs.size() + " requerimiento(s)");
    }
}
