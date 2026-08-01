<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Auth;

/**
 * Proporciona los métodos para la autenticación de usuarios.
 *
 * @package DLUnire\DLAuth\Auth
 * @author David E Luna M <info@dlunire.dev>
 * @copyright 2026 DLUnire
 * @license MIT
 */
abstract class Auth {
    /**
     * Intervalo, en segundos, durante el cual una sesión se considera
     * válida sin necesidad de re-confirmarla contra la base de datos.
     *
     * El diseño replica el mecanismo de TTL (Time To Live) de una caché
     * DNS: mientras no haya transcurrido este intervalo desde el último
     * `timestamp` registrado, la sesión se acepta como válida sin ningún
     * costo de I/O. Al expirar, {@see self::needs_revalidation()} señala
     * que toca consultar la fuente autoritativa (la base de datos, vía el
     * repositorio de sesiones/revocación que implemente el consumidor de
     * esta clase), y {@see self::mark_revalidated()} "renueva la caché"
     * actualizando el timestamp, tal como un resolutor DNS refresca un
     * registro tras re-consultarlo al servidor autoritativo.
     *
     * @var int $revalidation_ttl
     */
    private int $revalidation_ttl = 300;

    /**
     * Opcional. La URI del usuario.
     *
     * @var non-empty-string|null $uri
     */
    private ?string $uri = null;

    /**
     * Opcional. La dirección IP del usuario.
     *
     * @var string|null $ip
     */
    private ?string $ip = null;

    /**
     * Esto no es opcional. Sin embargo, si no es posible capturarlo u obtenerlo
     * de otra manera, se establece a `null`.
     *
     * @var string|null $user_agent
     */
    private readonly ?string $user_agent;

    /**
     * Opcional. Indica si el usuario ha completado la autenticación de dos factores.
     *
     * @var bool $two_factor
     */
    private bool $two_factor = false;

    /**
     * Opcional. El token de autenticación de dos factores del usuario.
     *
     * @var string|null $two_factor_token
     */
    private ?string $two_factor_token = null;

    /**
     * Constructor de la clase Auth.
     *
     * Inicializa las propiedades de la clase con los valores de las variables de entorno.
     */
    public function __construct() {
        $this->user_agent = $_SERVER['HTTP_USER_AGENT'] ?? null;
    }

    /**
     * Establece la dirección IP del usuario.
     *
     * @param string $ip La dirección IP del usuario.
     * @return self
     */
    public function set_ip(string $ip): self {
        $this->ip = $ip;
        return $this;
    }

    /**
     * Establece la URI del usuario.
     *
     * @param string $uri La URI del usuario.
     * @return self
     */
    public function set_uri(string $uri): self {
        $this->uri = $uri;
        return $this;
    }

    /**
     * Crea una variable de sesión a partir de la información del token. La información
     * del token es el resultado de la autenticación o confirmación de la cuenta.
     *
     * @param string $field El campo de la sesión a crear.
     * @param array $data Los datos adicionales a almacenar en la sesión.
     * @return bool True si la sesión se creó correctamente, false en caso contrario.
     */
    public function create_session_user(string $field, array $data = []): bool {
        return $this->set_session_data(field: $field, data: $data);
    }

    /**
     * Obtiene los datos de la sesión a partir de un campo específico.
     *
     * @param string $field El campo de la sesión a obtener.
     * @return ?array Los datos de la sesión, o null si no se encuentra.
     */
    public function get_session_data(string $field): ?array {
        return $_SESSION[$field] ?? null;
    }

    /**
     * Establece los datos de la sesión para un campo específico.
     *
     * @param string $field El campo de la sesión a establecer.
     * @param array $data Los datos a almacenar en la sesión.
     * @return bool True si los datos se establecieron correctamente, false en caso contrario.
     */
    private function set_session_data(string $field, array $data): bool {
        if ($this->get_session_data($field) !== null) {
            return false;
        }

        $_SESSION[$field] = [
            'data' => $data,
            'timestamp' => time(),
            'token' => hash('sha384', random_bytes(150)),
            "uri" => $this->uri,
            "user_agent" => $this->user_agent,
            "ip" => $this->ip,
            "two_factor" => $this->two_factor,
        ];
        return true;
    }

    /**
     * Establece el intervalo de revalidación (TTL) en segundos.
     *
     * Valores bajos aumentan la frecuencia de consultas a la base de datos
     * pero reducen la ventana de exposición tras una revocación global de
     * sesiones; valores altos hacen lo contrario. Este valor es análogo al
     * TTL de un registro DNS: cuanto más bajo, más rápido se propaga un
     * cambio (revocación), pero a mayor costo de "re-resolución" (consulta).
     *
     * @param int $seconds Segundos de vigencia antes de exigir revalidación.
     * @return self
     */
    public function set_revalidation_ttl(int $seconds): self {
        $this->revalidation_ttl = $seconds;
        return $this;
    }

    /**
     * Determina si la sesión asociada a un campo requiere ser revalidada
     * contra la fuente autoritativa (típicamente la base de datos, a
     * través del repositorio de revocación que use el consumidor de esta
     * clase) antes de confiar en ella.
     *
     * El comportamiento replica una caché DNS: mientras no haya
     * transcurrido {@see self::$revalidation_ttl} segundos desde el
     * `timestamp` guardado en la sesión, este método devuelve `false` y
     * el llamador puede confiar en la sesión sin ningún acceso a la base
     * de datos. Al expirar el TTL, devuelve `true`, señal de que toca
     * consultar la fuente autoritativa una única vez y, si la sesión
     * sigue siendo válida, invocar {@see self::mark_revalidated()} para
     * renovar el TTL.
     *
     * Si el campo no existe en sesión, o carece de `timestamp` (dato
     * corrupto o sesión creada por una versión anterior del esquema), se
     * devuelve `true` por seguridad: ante la duda, se prefiere forzar una
     * consulta a la base de datos antes que confiar ciegamente en un dato
     * incompleto.
     *
     * @param string $field El campo de la sesión a evaluar.
     * @return bool `true` si toca consultar la base de datos; `false` si
     * la sesión sigue siendo válida sin necesidad de consultarla.
     */
    public function needs_revalidation(string $field): bool {
        $session = $this->get_session_data($field);

        if ($session === null || !isset($session['timestamp'])) {
            return true;
        }

        $elapsed = time() - (int) $session['timestamp'];
        return $elapsed >= $this->revalidation_ttl;
    }

    /**
     * Marca una sesión como recién revalidada, renovando su `timestamp`
     * al momento actual.
     *
     * Debe invocarse únicamente después de que el llamador haya consultado
     * la fuente autoritativa (p. ej. comparado contra un `token_version`
     * o `valid_since` en base de datos) y haya confirmado que la sesión
     * sigue siendo legítima. Renovar el `timestamp` sin esa confirmación
     * previa anularía por completo el propósito del mecanismo de TTL,
     * porque extendería la confianza en una sesión sin haberla verificado.
     *
     * A diferencia de {@see self::set_session_data()} (que es "write-once"
     * y rechaza sobrescribir una sesión existente), este método actualiza
     * deliberadamente una sesión ya existente, ya que su único propósito
     * es refrescar el TTL de algo que ya se confirmó válido.
     *
     * @param string $field El campo de la sesión a revalidar.
     * @return bool `true` si la sesión existía y se renovó; `false` si el
     * campo no existe (nada que revalidar).
     */
    public function mark_revalidated(string $field): bool {
        $session = $this->get_session_data($field);

        if ($session === null) {
            return false;
        }

        $session['timestamp'] = time();
        $_SESSION[$field] = $session;
        return true;
    }
}
