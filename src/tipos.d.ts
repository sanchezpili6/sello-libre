// node-forge publica tipos solo para su entrada principal; los submódulos de lib/ se
// importan por separado (ver src/crypto/forge.ts).
declare module "node-forge/lib/forge" {
  const forge: unknown;
  export default forge;
}
declare module "node-forge/lib/*";
