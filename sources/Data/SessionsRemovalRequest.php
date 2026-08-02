<?php

/**
 * MIT License
 *
 * Copyright (c) 2026 David E Luna M (DLUnire)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */

declare(strict_types=1);

namespace DLUnire\DLAuth\Data;

/**
 * Determina, a partir de un array asociativo arbitrario, si una sesión
 * debe revocarse en todos los dispositivos.
 *
 * Admite dos modos de uso:
 *
 * 1. **Búsqueda por clave explícita** (recomendado): se indica de
 *    antemano, vía {@see self::set_key()}, cuál campo del array
 *    contiene el indicador de revocación. Es el modo seguro cuando el
 *    array puede traer más de una columna (p. ej. el resultado
 *    completo de una fila de base de datos), porque no depende del
 *    orden en que esas columnas lleguen.
 *
 * 2. **Búsqueda posicional** (sin llamar a `set_key()`): toma el
 *    primer campo del array, sea cual sea su nombre. Es una prueba de
 *    concepto pensada para el caso más simple, donde el array trae un
 *    único campo y no hay ambigüedad posible sobre cuál es. No debe
 *    usarse si el array puede traer más de una columna, ya que el
 *    orden de los campos de un array asociativo no está garantizado
 *    salvo que el propio código que lo construye lo garantice
 *    explícitamente (p. ej. un `SELECT` de una sola columna).
 *
 * @package DLUnire\DLAuth\Auth
 * @author David E Luna M <info@dlunire.dev>
 * @copyright 2026 DLUnire
 * @license MIT
 */
final class SessionsRemovalRequest {

    /**
     * Indica si debe ser revocada la sesión en todos los dispositivos.
     *
     * Por defecto es `false`: ante cualquier ausencia de dato o
     * ambigüedad, se prefiere no revocar en vez de revocar por error.
     *
     * @var bool $revoke
     */
    private bool $removable = false;

    /**
     * Clave de búsqueda del array asociativo.
     *
     * `null` indica que no se ha establecido una clave explícita, y por
     * tanto {@see self::capture_value()} recurrirá al modo posicional
     * (primer campo del array).
     *
     * @var string|null $key
     */
    private ?string $key = null;

    /**
     * Establece la clave de búsqueda del array asociativo.
     *
     * Al establecer una clave explícita, {@see self::capture_value()}
     * deja de depender del orden de los campos del array y busca
     * únicamente por este nombre — el modo seguro para arrays con más
     * de una columna.
     *
     * @param string $key Clave o índice del array.
     * @return self Permite encadenar llamadas (fluent interface).
     */
    public function set_key(string $key): self {
        $this->key = trim($key);
        return $this;
    }

    /**
     * Captura el valor de revocación a partir de un array asociativo.
     *
     * El comportamiento depende de si se configuró una clave explícita
     * mediante {@see self::set_key()}:
     *
     * - Si hay clave configurada, se busca `$data[$key]` directamente.
     *   Si la clave no existe en `$data`, se asume `0` (no revocar) en
     *   lugar de lanzar un error — ante la ausencia del dato, se
     *   prefiere el resultado más seguro (no revocar) sobre una
     *   excepción.
     * - Si no hay clave configurada, se toma el valor del primer campo
     *   del array, sin importar su nombre (modo posicional, ver nota
     *   de diseño en el docblock de la clase).
     * - Si `$data` está vacío, `$revoke` queda en `false`.
     *
     * En ambos modos, la comparación es estricta (`=== 1`): se espera
     * que el valor de revocación llegue como entero `1`/`0` (el formato
     * habitual al leer directamente de una consulta a base de datos).
     * Si la fuente de datos pudiera entregar el valor como `string`
     * (p. ej. `"1"` en vez de `1`, según el driver de base de datos),
     * esta comparación no lo reconocería como revocación — conviene
     * verificar el tipo real que devuelve la fuente antes de usar esta
     * clase con ella.
     *
     * @param array $data Array asociativo del cual extraer el valor de
     * revocación (p. ej. el resultado de una consulta a base de datos).
     * @return self Permite encadenar llamadas (fluent interface).
     */
    public function capture_value(array $data): self {

        if (\is_string($this->key) && $this->key !== '') {
            $this->removable = ($data[$this->key] ?? 0) === 1;
            return $this;
        }

        foreach ($data as $key => $value) {
            $this->removable = $value === 1;
            return $this;
        }

        $this->removable = false;
        return $this;
    }

    /**
     * Indica si, según el último array procesado por
     * {@see self::capture_value()}, la sesión debe revocarse en todos
     * los dispositivos.
     *
     * @return bool
     */
    public function is_removable(): bool {
        return $this->removable;
    }
}
