# DLAuth

`DLAuth` proporciona una capa de autenticación por sesión HTTP con un
mecanismo de revalidación perezosa (TTL) inspirado en la resolución de
caché DNS, diseñado para minimizar las consultas a la base de datos sin
sacrificar la capacidad de revocar sesiones de forma efectiva —incluyendo
"cerrar sesión en todos los dispositivos".

## Filosofía de diseño

1. **No hay consulta a base de datos en el camino caliente.** Cada
   request autenticado se valida por el estado de la sesión local
   (`$_SESSION`), no contra una fuente externa.
2. **La fuente autoritativa solo se consulta cuando expira un TTL
   configurable**, no en cada petición. Es análogo a un resolutor DNS:
   mientras el TTL no expire, se confía en el dato cacheado.
3. **`DLAuth` no impone ningún motor de persistencia.** Ni `Auth` ni
   ninguna otra clase del paquete ejecutan consultas a base de datos por
   sí mismas. El programador decide libremente de dónde obtiene el dato
   de revocación (base de datos, archivo, caché, un array fijo para
   pruebas) y se lo entrega a `DLAuth` ya resuelto.

## Componentes

- **`Auth`** (clase abstracta): gestiona la sesión local y el TTL de
  revalidación.
- **`RevokeSession`**: interpreta un array asociativo arbitrario para
  determinar si una sesión debe revocarse en todos los dispositivos, sin
  tocar ninguna base de datos por sí misma.

  📄 Documentación y tutorial completo: [`documentation/RevokeSession.md`](documentation/RevokeSession.md)

## Instalación

```bash
composer require dlunire/dlauth
```

## Ejemplo rápido

```php
use DLUnire\DLAuth\Auth\RevokeSession;

if ($auth->needs_revalidation('user')) {
    // El programador decide de dónde sale este array —
    // DLAuth nunca consulta la base de datos por su cuenta.
    $data = Revoke::where('user_uuid', $uuid)->first();

    $revoked = (new RevokeSession())
        ->set_key('revoke')
        ->capture_value($data)
        ->is_revoked();

    if ($revoked) {
        $auth->invalidate_session('user');
    } else {
        $auth->mark_revalidated('user');
    }
}
```

Para el detalle completo de `RevokeSession` —modos de uso, reglas de
decisión, ejemplos de pruebas automatizadas sin base de datos— consulta
[`documentation/RevokeSession.md`](documentation/RevokeSession.md).

## Licencia

MIT © 2026 David E Luna M (DLUnire)