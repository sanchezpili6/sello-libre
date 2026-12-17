// Muestra qué datos saca Certifica del .cer de una e.firma para el trámite de CSD
// (mx.sat.gob.f.e: c = nombre, e = RFC, f = RFC del representante, h = CURP,
// i = CURP del representante). Llama a las clases de reference/Certifica.jar por reflexión;
// el jar no se sube al repo.
//
// Uso: javac -d /tmp/ref tools/referencia/DatosEfirma.java
//      java -cp "/tmp/ref:reference/Certifica.jar" DatosEfirma efirma.cer [...]

import java.nio.file.Files;
import java.nio.file.Paths;

public class DatosEfirma {
  public static void main(String[] args) throws Exception {
    String[][] metodos = {{"c", "nombre"}, {"e", "rfc"}, {"f", "rfcRepresentante"}, {"h", "curp"}, {"i", "curpRepresentante"}};
    for (String archivo : args) {
      Object e = Class.forName("mx.sat.gob.f.e").getConstructor(byte[].class)
          .newInstance((Object) Files.readAllBytes(Paths.get(archivo)));
      System.out.println("== " + archivo);
      for (String[] m : metodos) {
        System.out.println(m[1] + " = [" + e.getClass().getMethod(m[0]).invoke(e) + "]");
      }
    }
  }
}
