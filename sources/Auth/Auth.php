<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Auth;

/**
 * Clase base abstracta para la autenticación de usuarios basada en sesión
 * HTTP nativa de PHP (`$_SESSION`).
 *
 * Responsabilidades de esta clase:
 * - Construir y leer el registro de sesión (identidad, metadatos de
 *   contexto, estado de doble factor).
 * - Decidir, mediante un mecanismo de TTL análogo a una caché DNS, cuándo
 *   una sesión debe revalidarse contra una fuente autoritativa externa
 *   (típicamente una base de datos), evitando consultarla en cada
 *   petición.
 * - Orquestar la revocación de sesiones, tanto local (este dispositivo)
 *   como global (todos los dispositivos del usuario), sin conocer el
 *   mecanismo de persistencia concreto usado para la revocación global.
 *
 * Lo que esta clase **no** hace, de forma deliberada: no se conecta a
 * ninguna base de datos, no define un motor ni un esquema de tablas, y no
 * implementa el mecanismo de propagación de la revocación global — eso se
 * delega a la subclase concreta a través de {@see self::revoke_all_sessions()}.
 * Esta separación permite que `DLAuth` no imponga ningún motor de
 * persistencia particular a quien lo consuma.
 *
 * @package DLUnire\DLAuth\Auth
 * @author David E Luna M <info@dlunire.dev>
 * @copyright 2026 DLUnire
 * @license MIT
 */
abstract class Auth {
    /**
     * Intervalo, en segundos, durante el cual una sesión se considera
     * válida sin necesidad de re-confirmarla contra la fuente
     * autoritativa (típicamente una base de datos).
     *
     * El diseño replica el mecanismo de TTL (Time To Live) de una caché
     * DNS: mientras no haya transcurrido este intervalo desde el último
     * `timestamp` registrado, la sesión se acepta como válida sin ningún
     * costo de I/O. Al expirar, {@see self::needs_revalidation()} señala
     * que toca consultar la fuente autoritativa, y
     * {@see self::mark_revalidated()} "renueva la caché" actualizando el
     * timestamp, tal como un resolutor DNS refresca un registro tras
     * re-consultarlo al servidor autoritativo.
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
     * Opcional. Indica si el usuario ha completado la autenticación de dos
     * factores.
     *
     * @var bool $two_factor
     */
    private bool $two_factor = false;

    /**
     * Opcional. El token de autenticación de dos factores del usuario.
     *
     * Este valor no lo genera esta clase: se espera que provenga de un
     * flujo externo ya completado (validación contra Google Authenticator,
     * Microsoft Authenticator, un proveedor de OTP por SMS/email, etc.)
     * antes de invocar {@see self::set_two_factor_token()}.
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
     * Establece si el usuario ha completado la autenticación de dos
     * factores.
     *
     * Este valor se incorpora a la sesión en el momento en que
     * {@see self::set_session_data()} la crea, por lo que debe
     * establecerse **antes** de invocar {@see self::create_session_user()}
     * para que quede reflejado en los datos guardados; modificarlo después
     * de creada la sesión no altera retroactivamente lo ya almacenado en
     * `$_SESSION`.
     *
     * @param bool $two_factor
     * @return self
     */
    public function set_two_factor(bool $two_factor): self {
        $this->two_factor = $two_factor;
        return $this;
    }

    /**
     * Establece el token de autenticación de dos factores del usuario.
     *
     * Este valor no lo genera `Auth`: proviene de un flujo externo ya
     * completado antes de llamar a este método (validación contra un
     * proveedor de OTP/autenticador). `Auth` únicamente transporta ese
     * resultado hacia la sesión mediante {@see self::set_session_data()};
     * no valida, genera ni interpreta el token en sí.
     *
     * Al igual que {@see self::set_two_factor()}, solo tiene efecto sobre
     * sesiones creadas *después* de esta llamada.
     *
     * @param string $two_factor_token
     * @return self
     */
    public function set_two_factor_token(string $two_factor_token): self {
        $this->two_factor_token = $two_factor_token;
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
     * Es "write-once" de forma deliberada: si el campo ya existe, no lo
     * sobrescribe y devuelve `false`. Esto evita que una segunda llamada
     * accidental a {@see self::create_session_user()} destruya una sesión
     * ya activa (y su `token` aleatorio) sin que el llamador lo advierta.
     * La única vía soportada para "renovar" una sesión existente es
     * {@see self::mark_revalidated()}, que actualiza únicamente el
     * `timestamp`, no el resto del registro.
     *
     * La forma del array resultante corresponde conceptualmente al DTO de
     * registro de sesión del módulo (véase la nota de diseño en la
     * documentación del paquete); se mantiene como array asociativo aquí
     * porque es el formato que PHP serializa de forma nativa en
     * `$_SESSION`.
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
            "two_factor_token" => $this->two_factor_token,
        ];
        return true;
    }

    /**
     * Establece el intervalo de revalidación (TTL) en segundos.
     *
     * Es `protected` de forma deliberada: el TTL es una decisión de
     * política de la implementación concreta (la subclase que también
     * resuelve {@see self::revoke_all_sessions()}), no un parámetro que
     * un controlador o middleware deba poder alterar en mitad de una
     * petición. La subclase concreta debe invocarlo, típicamente, una sola
     * vez desde su propio constructor.
     *
     * Valores bajos aumentan la frecuencia de consultas a la fuente
     * autoritativa pero reducen la ventana de exposición tras una
     * revocación global de sesiones; valores altos hacen lo contrario.
     * Es análogo al TTL de un registro DNS.
     *
     * @param int $seconds Segundos de vigencia antes de exigir revalidación.
     * @return self
     */
    protected function set_revalidation_ttl(int $seconds): self {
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
     * el llamador puede confiar en la sesión sin ningún acceso a la fuente
     * autoritativa. Al expirar el TTL, devuelve `true`, señal de que toca
     * consultar la fuente autoritativa una única vez y, si la sesión sigue
     * siendo válida, invocar {@see self::mark_revalidated()} para renovar
     * el TTL.
     *
     * Si el campo no existe en sesión, o carece de `timestamp` (dato
     * corrupto o sesión creada por una versión anterior del esquema), se
     * devuelve `true` por seguridad: ante la duda, se prefiere forzar una
     * consulta a la fuente autoritativa antes que confiar ciegamente en un
     * dato incompleto.
     *
     * @param string $field El campo de la sesión a evaluar.
     * @return bool `true` si toca consultar la fuente autoritativa;
     * `false` si la sesión sigue siendo válida sin necesidad de
     * consultarla.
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
     * la fuente autoritativa y haya confirmado que la sesión sigue siendo
     * legítima. Renovar el `timestamp` sin esa confirmación previa
     * anularía por completo el propósito del mecanismo de TTL.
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

    /**
     * Invalida inmediatamente la sesión asociada a un campo, sin esperar
     * a que expire su TTL.
     *
     * Es el equivalente local a que un resolutor DNS descarte un registro
     * cacheado antes de su expiración natural: se usa cuando el propio
     * proceso ya sabe (por ejemplo, tras recibir el resultado de una
     * consulta de revocación) que la sesión ya no es válida.
     *
     * @param string $field El campo de la sesión a invalidar.
     * @return bool `true` si existía y se eliminó; `false` si no existía.
     */
    public function invalidate_session(string $field): bool {
        if (!isset($_SESSION[$field])) {
            return false;
        }

        unset($_SESSION[$field]);
        return true;
    }

    /**
     * Revoca la sesión asociada a un campo, y opcionalmente propaga la
     * revocación a todos los demás dispositivos del usuario.
     *
     * Cuando `$revoke_all` es `false`, esta operación es puramente local y
     * `$user_id` no se utiliza. Cuando `$revoke_all` es `true`, `$user_id` es
     * obligatorio, ya que {@see self::revoke_all_sessions()} necesita saber a
     * qué usuario aplicar la revocación global.
     *
     * @param string $field El campo de la sesión local a invalidar.
     * @param bool $revoke_all `true` para propagar la revocación a todos los
     * demás dispositivos del usuario; `false` para afectar solo esta sesión.
     * @param string|int|null $user_id Identificador del usuario. Requerido si
     * `$revoke_all` es `true`; ignorado en caso contrario.
     * @return bool `true` si la sesión local existía y se invalidó; `false`
     * si no había nada que invalidar localmente.
     *
     * @throws \InvalidArgumentException Si `$revoke_all` es `true` y no se
     * proporcionó `$user_id`.
     */
    public function revoke_session(string $field, bool $revoke_all = false, string|int|null $user_id = null): bool {
        $invalidated = $this->invalidate_session($field);

        if ($revoke_all) {
            if ($user_id === null) {
                throw new \InvalidArgumentException(
                    'Se requiere el identificador del usuario ($user_id) para revocar todas las sesiones.'
                );
            }

            $this->revoke_all_sessions($user_id);
        }

        return $invalidated;
    }

    /**
     * Propaga la revocación a todas las sesiones del usuario indicado, en
     * todos sus dispositivos.
     *
     * Cada implementación concreta de `Auth` debe resolver este método contra
     * su propio mecanismo de persistencia (véase {@see SessionRevocationStore}).
     *
     * @param string|int $user_id Identificador del usuario cuyas sesiones se
     * van a revocar globalmente.
     * @return void
     */
    abstract protected function revoke_all_sessions(string|int $user_id): void;
}
