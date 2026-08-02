<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Data;

/**
 * DTO inmutable que describe la forma canónica de un registro de sesión
 * en el ecosistema DLUnire.
 *
 * Se instancia proporcionando el nombre del campo (clave) bajo el cual
 * está almacenada la sesión en la superglobal `$_SESSION`. Extrae los
 * datos directamente y expone sus valores a través de propiedades
 * de solo lectura (readonly).
 *
 * @package DLUnire\DLAuth\Data
 * @author David E Luna M <info@dlunire.dev>
 * @copyright 2026 DLUnire
 * @license MIT
 */
final class SessionData {
    /**
     * Indica si la sesión es válida y no ha expirado.
     * @var bool Indica si la sesión es válida y no ha expirado.
     */
    public readonly bool $is_valid_session;

    /**
     * Datos adicionales suministrados al crear la sesión (p. ej. información del usuario).
     * @var array
     */
    public readonly array $data;

    /**
     * Marca de tiempo UNIX de la creación o última revalidación de la sesión.
     * @var int
     */
    public readonly int $timestamp;

    /**
     * Identificador aleatorio único de la sesión (hash).
     * @var string
     */
    public readonly string $token;

    /**
     * URI asociada al contexto de la petición al momento de crear la sesión.
     * @var string|null
     */
    public readonly ?string $uri;

    /**
     * Cadena del agente de usuario (User-Agent) capturada al iniciar sesión.
     * @var string|null
     */
    public readonly ?string $user_agent;

    /**
     * Dirección IP del cliente al momento de la creación de la sesión.
     * @var string|null
     */
    public readonly ?string $ip;

    /**
     * Indica si la sesión ha completado satisfactoriamente el doble factor de autenticación (2FA).
     * @var bool
     */
    public readonly bool $two_factor;

    /**
     * Token o código emitido por un proveedor externo de 2FA.
     * @var string|null
     */
    public readonly ?string $two_factor_token;

    /**
     * Constructor de la clase SessionData.
     *
     * Busca en la superglobal `$_SESSION` los datos correspondientes al
     * campo especificado y delega su carga en las propiedades inmutables.
     * Si el campo no existe en `$_SESSION`, se carga con un array vacío,
     * lo cual deja {@see self::$is_valid_session} en `false` y el resto
     * de propiedades en sus valores por defecto (ver
     * {@see self::load_data()}).
     *
     * @param string $field Clave del arreglo de sesión (ej. 'session_data').
     */
    public function __construct(string $field) {
        $data = $_SESSION[$field] ?? [];
        $this->load_data($data);
    }

    /**
     * Inicializa las propiedades del DTO a partir del array asociativo.
     *
     * No valida la forma del array ni lanza ninguna excepción ante datos
     * incompletos o corruptos: cada propiedad usa un valor por defecto
     * seguro (`?? []`, `?? 0`, `?? ''`, `?? null`, `?? false`) si el
     * campo correspondiente no está presente. Es una decisión deliberada
     * de "fail-safe": ante un array con forma inesperada, se prefiere
     * construir un `SessionData` con valores por defecto (y, en la
     * mayoría de los casos, `$is_valid_session === false` si el array
     * llega vacío) antes que interrumpir la ejecución con una excepción.
     *
     * @param array $data Arreglo con los datos extraídos de la sesión.
     * @return void
     */
    private function load_data(array $data): void {
        $this->is_valid_session = \count($data) > 0;

        $this->data = $data['data'] ?? [];
        $this->timestamp = (int) ($data['timestamp'] ?? 0);
        $this->token = $data['token'] ?? '';
        $this->uri = $data['uri'] ?? null;
        $this->user_agent = $data['user_agent'] ?? null;
        $this->ip = $data['ip'] ?? null;
        $this->two_factor = (bool) ($data['two_factor'] ?? false);
        $this->two_factor_token = $data['two_factor_token'] ?? null;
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
