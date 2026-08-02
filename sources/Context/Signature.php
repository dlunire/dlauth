<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Context;

/**
 * Calcula y expone el hash SHA-384 de un valor de entrada.
 *
 * Es una envoltura mínima e inmutable sobre `hash('sha384', ...)`: el
 * hash se calcula una única vez, en el momento de construir la instancia,
 * y queda disponible de solo lectura a través de {@see self::get_hash()}.
 *
 * Nota de nomenclatura: se llama `Signature` porque es el bloque de
 * construcción base para operaciones de firma dentro de `DLAuth` (p. ej.
 * el `token` aleatorio de {@see \DLUnire\DLAuth\Data\SessionData}), pero
 * esta clase por sí sola **no produce una firma criptográfica real** —
 * no usa ninguna clave secreta (no es HMAC), es un hash plano. Cualquier
 * garantía de autenticidad/integridad debe construirse por encima de
 * esta clase (p. ej. combinando `$input` con un secreto del servidor
 * antes de pasarlo al constructor), no asumirla por el nombre de la
 * clase.
 *
 * @package DLUnire\DLAuth\Context
 * @author David E Luna M <info@dlunire.dev>
 * @copyright 2026 DLUnire
 * @license MIT
 */
final class Signature {
    /**
     * Hash SHA-384 calculado a partir del `$input` recibido en el
     * constructor.
     *
     * @var string $hash
     */
    private readonly string $hash;

    /**
     * @param string $input Valor de entrada sobre el cual calcular el
     * hash. No se valida su longitud ni contenido — cualquier string es
     * aceptado.
     */
    public function __construct(string $input) {
        $this->set_signature($input);
    }

    /**
     * Calcula el hash SHA-384 de `$input` y lo asigna a
     * {@see self::$hash}.
     *
     * @param string $input
     * @return void
     */
    private function set_signature(string $input): void {
        $this->hash = \hash('sha384', $input);
    }

    /**
     * Obtiene el hash SHA-384 calculado a partir del `$input` original.
     *
     * @return string Hash en representación hexadecimal (96 caracteres).
     */
    public function get_hash(): string {
        return $this->hash;
    }
}
