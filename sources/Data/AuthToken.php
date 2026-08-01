<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Data;

/**
 * DTO inmutable que describe la forma canónica de un registro de sesión
 * de `DLAuth`.
 *
 * Esta clase documenta y tipa la estructura que hoy se construye como
 * array asociativo dentro de {@see \DLUnire\DLAuth\Auth\Auth::set_session_data()}.
 * No sustituye ese array por ahora (PHP serializa arrays de forma nativa
 * en `$_SESSION` sin fricción), pero sirve como referencia tipada única
 * de la forma del registro, y como punto de partida si en el futuro se
 * decide envolver la sesión en un objeto en lugar de un array crudo.
 *
 * @package DLUnire\DLAuth\__NAMESPACE_PENDIENTE__
 * @author David E Luna M <info@dlunire.dev>
 * @copyright 2026 DLUnire
 * @license MIT
 */
final class AuthToken {
 // TODO: nombre definitivo (p. ej. SessionRecord, SessionPayload)
    /**
     * @param array $data Datos adicionales suministrados por el llamador
     * al crear la sesión (p. ej. identificador de usuario, roles).
     * @param int $timestamp Marca de tiempo UNIX del último momento en que
     * la sesión fue creada o revalidada. Es el valor que
     * {@see \DLUnire\DLAuth\Auth\Auth::needs_revalidation()} compara
     * contra el TTL configurado.
     * @param non-empty-string $token Identificador aleatorio único de la
     * sesión, generado con `hash('sha384', random_bytes(150))`.
     * @param non-empty-string|null $uri URI asociada al contexto en que se
     * creó la sesión, si se configuró.
     * @param string|null $user_agent Cabecera `User-Agent` capturada al
     * momento de crear la sesión.
     * @param string|null $ip Dirección IP capturada al momento de crear
     * la sesión.
     * @param bool $two_factor Indica si el usuario completó la
     * autenticación de dos factores antes de crear esta sesión.
     * @param string|null $two_factor_token Token de doble factor emitido
     * por un proveedor externo (Google Authenticator, Microsoft
     * Authenticator, OTP por SMS/email, etc.), transportado sin
     * validación adicional por `Auth`.
     */
    public function __construct(
        public readonly array $data,
        public readonly int $timestamp,
        public readonly string $token,
        public readonly ?string $uri,
        public readonly ?string $user_agent,
        public readonly ?string $ip,
        public readonly bool $two_factor,
        public readonly ?string $two_factor_token,
    ) {
    }

    /**
     * Reconstruye el DTO a partir del array asociativo tal como se
     * almacena hoy en `$_SESSION[$field]`.
     *
     * @param array $session
     * @return self
     */
    public static function from_array(array $session): self {
        return new self(
            data: $session['data'] ?? [],
            timestamp: (int) ($session['timestamp'] ?? 0),
            token: $session['token'] ?? '',
            uri: $session['uri'] ?? null,
            user_agent: $session['user_agent'] ?? null,
            ip: $session['ip'] ?? null,
            two_factor: (bool) ($session['two_factor'] ?? false),
            two_factor_token: $session['two_factor_token'] ?? null,
        );
    }

    /**
     * Convierte el DTO de vuelta al array asociativo que `$_SESSION`
     * espera almacenar.
     *
     * @return array
     */
    public function to_array(): array {
        return [
            'data' => $this->data,
            'timestamp' => $this->timestamp,
            'token' => $this->token,
            'uri' => $this->uri,
            'user_agent' => $this->user_agent,
            'ip' => $this->ip,
            'two_factor' => $this->two_factor,
            'two_factor_token' => $this->two_factor_token,
        ];
    }
}
