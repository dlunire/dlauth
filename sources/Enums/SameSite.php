<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Enums;

/**
 * Representa los valores válidos para el atributo `SameSite` de una cookie HTTP.
 *
 * `SameSite` controla si una cookie se envía en peticiones de origen cruzado
 * (cross-site), siendo la defensa nativa del navegador contra ataques CSRF.
 *
 * - {@see self::STRICT}: la cookie nunca se envía en peticiones cross-site,
 *   ni siquiera al navegar desde un enlace externo. Es la opción más segura,
 *   pero puede romper flujos legítimos (p. ej. volver de una pasarela de pago
 *   externa y perder la sesión).
 * - {@see self::LAX}: la cookie se envía en navegación de nivel superior
 *   (top-level) con métodos seguros (como seguir un enlace), pero no en
 *   subrecursos cross-site (imágenes, iframes, fetch/XHR de otro origen).
 *   Es también el valor por defecto que usa {@see \DLUnire\DLAuth\Context\Cookie}
 *   cuando no se configura explícitamente ninguna política `SameSite`.
 * - {@see self::NONE}: la cookie se envía en cualquier contexto, incluido
 *   cross-site. Requiere obligatoriamente el atributo `Secure` (HTTPS); los
 *   navegadores modernos rechazan `SameSite=None` sin `Secure`.
 *
 * @see https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesite
 *
 * @package DLUnire\DLAuth\Enums
 */
enum SameSite: string {
    /**
     * La cookie solo se envía en peticiones same-site.
     */
    case STRICT = 'Strict';

    /**
     * La cookie se envía en navegación same-site y en navegación top-level
     * cross-site iniciada por el usuario (seguir un enlace).
     */
    case LAX = 'Lax';

    /**
     * La cookie se envía en cualquier contexto, same-site o cross-site.
     * Exige `Secure=true` en `Cookie::set_secure()`; de lo contrario el
     * navegador descarta la cookie silenciosamente.
     */
    case NONE = 'None';
}
