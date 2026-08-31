# Tutorial: `RevokeSession`

`RevokeSession` es la pieza que decide, a partir de un array cualquiera, si una sesión debe revocarse en todos los dispositivos del usuario. No consulta ninguna base de datos por sí misma — solo interpreta el resultado que tú le entregues, sin importar de dónde venga ese resultado.

## 1. Idea general

El flujo siempre es el mismo, sin importar la fuente de datos:

```none
tú obtienes un array  →  RevokeSession lo interpreta  →  is_revoked() te dice sí/no
```

`RevokeSession` nunca sabe si ese array vino de MySQL, de un array fijo para pruebas, de una API externa, o de cualquier otra cosa. Solo le importa el array.

## 2. Uso básico con clave explícita (recomendado)

Si tu array trae más de un campo (por ejemplo, el resultado completo de una fila de base de datos), indica explícitamente cuál es el campo que decide la revocación con `set_key()`:

```php
use DLAuth\Auth\RevokeSession;

$session = new RevokeSession();

$revoked = $session
    ->set_key('revoke')
    ->capture_value(Revoke::where('user_uuid', $uuid)->first())
    ->is_revoked();

if ($revoked) {
    // cerrar la sesión local, tal como vimos con Auth::invalidate_session()
}
```

Aquí `Revoke::where(...)->first()` puede devolver, por ejemplo:

```php
[
    'id' => 42,
    'user_uuid' => '...',
    'revoke' => 1,
    'created_at' => '...',
]
```

`RevokeSession` busca únicamente el campo `'revoke'` dentro de ese array, sin que le importe cuántos otros campos traiga ni en qué orden vengan.

## 3. Uso sin base de datos, para pruebas automatizadas

Como `RevokeSession` no sabe de dónde viene el array, puedes pasarle un array fijo, sin tocar ninguna base de datos:

```php
$session = new RevokeSession();

$revoked = $session
    ->set_key('revoke')
    ->capture_value(['revoke' => 1])
    ->is_revoked();

// $revoked === true
```

Esto te permite escribir tests unitarios rápidos y determinísticos para toda la lógica que depende de `is_revoked()`, sin levantar ninguna conexión real:

```php
public function test_revoca_cuando_el_campo_es_uno(): void {
    $session = (new RevokeSession())
        ->set_key('revoke')
        ->capture_value(['revoke' => 1]);

    $this->assertTrue($session->is_revoked());
}

public function test_no_revoca_cuando_el_campo_es_cero(): void {
    $session = (new RevokeSession())
        ->set_key('revoke')
        ->capture_value(['revoke' => 0]);

    $this->assertFalse($session->is_revoked());
}

public function test_no_revoca_cuando_el_campo_no_existe(): void {
    $session = (new RevokeSession())
        ->set_key('revoke')
        ->capture_value([]); // campo ausente

    $this->assertFalse($session->is_revoked());
}
```

## 4. Modo posicional (sin `set_key()`)

Si tu array trae un único campo, puedes omitir `set_key()` por completo — `RevokeSession` tomará el valor de ese primer campo, sin importar su nombre:

```php
$session = new RevokeSession();

$revoked = $session
    ->capture_value(['revoke' => 1])
    ->is_revoked();
```

**Úsalo solo cuando estés seguro de que el array trae exactamente un campo.** Si el array pudiera traer más de una columna, el orden de los campos no está garantizado, y el resultado dejaría de ser predecible. Para cualquier caso real con más de un campo, usa siempre `set_key()`.

## 5. Reglas de decisión que debes conocer

| Situación | Resultado de `is_revoked()` |
| --- | --- |
| El campo indicado existe y vale `1` (entero) | `true` |
| El campo indicado existe y vale `0` (entero) | `false` |
| El campo indicado **no existe** en el array | `false` (ante la duda, no se revoca) |
| El array está vacío y no se usó `set_key()` | `false` |

**Importante sobre el tipo del valor:** la comparación es estricta (`=== 1`). Si tu fuente de datos entrega el valor como `string` (por ejemplo `"1"` en vez de `1`, algo que puede pasar según el driver de base de datos que uses), `is_revoked()` devolverá `false` aunque "lógicamente" el dato diga que sí. Antes de usar `RevokeSession` con una fuente nueva, confirma qué tipo real te está devolviendo esa consulta.

## 6. Cómo encaja con el resto de `Auth`

`RevokeSession` no decide *cuándo* preguntar — eso lo hace el TTL de revalidación de `Auth` (`needs_revalidation()`). El flujo completo en un controlador se ve así:

```php
if ($auth->needs_revalidation('user')) {
    // Aquí, y solo aquí, se consulta la fuente de datos —
    // el propio programador decide de dónde viene ese array.
    $data = Revoke::where('user_uuid', $uuid)->first();

    $revoked = (new RevokeSession())
        ->set_key('revoke')
        ->capture_value($data)
        ->is_revoked();

    if ($revoked) {
        $auth->invalidate_session('user');
        // → redirigir a login
    } else {
        $auth->mark_revalidated('user');
    }
}
```

`Auth` controla el *cuándo* (el TTL); `RevokeSession` interpreta el *qué* (el resultado); el programador decide el *cómo* (de dónde sale ese resultado). Ninguna de las tres piezas necesita saber cómo funcionan las otras dos por dentro.
