<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Auth;

use DLUnire\DLAuth\Data\SessionData;

/**
 * Clase base abstracta para la autenticación de usuarios basada en sesión
 * HTTP nativa de PHP (`$_SESSION`).
 *
 * Cada instancia de `Auth` gestiona un único campo de sesión, fijado de
 * forma inmutable en el constructor ({@see self::$field}). Esto evita que
 * el consumidor tenga que repetir el nombre del campo en cada llamada:
 * aunque solo `$_SESSION` persiste entre peticiones (nunca el objeto en
 * sí), cada petición vuelve a instanciar `Auth`/`DLAuth` de todas formas,
 * así que fijar el campo una sola vez en el constructor no introduce
 * ningún costo adicional y simplifica el resto de la API.
 *
 * Responsabilidades de esta clase:
 * - Leer el registro de sesión (identidad, metadatos de contexto, estado
 *   de doble factor) a través de {@see SessionData}.
 * - Proveer, como bloques `protected`, las operaciones de bajo nivel
 *   sobre `$_SESSION` (escribir, revalidar, eliminar) que la subclase
 *   concreta compone para exponer su propia API pública.
 * - Decidir, mediante un mecanismo de TTL análogo a una caché DNS, cuándo
 *   una sesión debe revalidarse contra una fuente autoritativa externa
 *   (típicamente una base de datos), evitando consultarla en cada
 *   petición.
 * - Definir los puntos de extensión que cada subclase concreta debe
 *   resolver: {@see self::create_session_data()} (cómo se crea/orquesta
 *   una sesión nueva, incluyendo cualquier estado adicional que la
 *   subclase necesite mantener sincronizado) y
 *   {@see self::delete_all_sessions()} (cómo se decide y ejecuta la
 *   eliminación en todos los dispositivos del usuario).
 *
 * Lo que esta clase **no** hace, de forma deliberada: no se conecta a
 * ninguna base de datos, no define un motor ni un esquema de tablas, y no
 * decide por sí misma qué se elimina y bajo qué condición — eso se delega
 * por completo a la subclase concreta a través de
 * {@see self::delete_all_sessions()}, que a su vez recibe la decisión
 * desde un callback inyectado por el propio consumidor. Esta separación
 * permite que `DLAuth` no imponga ningún motor de persistencia particular
 * a quien lo consuma.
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
     * Nombre del campo de sesión que esta instancia gestiona, fijado de
     * forma inmutable en el constructor.
     *
     * Todos los métodos de instancia (`create_session_data()`,
     * `get_session_data()`, `mark_revalidated()`, `delete_session_data()`,
     * etc.) operan implícitamente sobre este campo, sin necesidad de que
     * el consumidor lo repita en cada llamada.
     *
     * @var string $field
     */
    protected readonly string $field;

    /**
     * Constructor de la clase Auth.
     *
     * @param string $field Nombre del campo de `$_SESSION` que esta
     * instancia va a gestionar.
     */
    public function __construct(string $field) {
        $this->user_agent = $_SERVER['HTTP_USER_AGENT'] ?? null;
        $this->field = trim($field);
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
     * establecerse **antes** de invocar {@see self::create_session_data()}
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
     * Obtiene e hidrata los datos de la sesión del campo gestionado por
     * esta instancia dentro de un objeto `SessionData`.
     *
     * Cada llamada instancia un `SessionData` nuevo, leído directamente
     * de `$_SESSION` en ese momento — no hay caché interna en `Auth`, así
     * que este método siempre refleja el estado más reciente de la
     * sesión, incluso si algo la modificó entre dos llamadas dentro de la
     * misma petición.
     *
     * @return SessionData Instancia con los datos de la sesión mapeados a
     * sus propiedades. Si no existe sesión en `$this->field`,
     * `SessionData::$is_valid_session` será `false`.
     */
    public function get_session_data(): SessionData {
        return new SessionData($this->field);
    }

    /**
     * Establece los datos de la sesión en `$this->field`.
     *
     * Es "write-once" de forma deliberada: si ya existe una sesión válida
     * en este campo, no la sobrescribe y devuelve `false`. Esto evita que
     * una segunda llamada accidental destruya una sesión ya activa (y su
     * `token` aleatorio) sin que el llamador lo advierta. La única vía
     * soportada para "renovar" una sesión existente es
     * {@see self::mark_revalidated()}, que actualiza únicamente el
     * `timestamp`, no el resto del registro.
     *
     * Es `protected`: la subclase concreta la usa como bloque de
     * construcción dentro de su propia implementación de
     * {@see self::create_session_data()}, que es el punto de entrada
     * público real para crear una sesión.
     *
     * @param array $data Los datos a almacenar en la sesión.
     * @return bool `true` si los datos se establecieron correctamente;
     * `false` si ya existía una sesión válida en este campo.
     */
    protected function set_session_data(array $data): bool {
        $session = $this->get_session_data();

        if ($session->is_valid_session) {
            return false;
        }

        $_SESSION[$this->field] = [
            'data' => $data,
            'timestamp' => time(),
            'token' => hash('sha384', random_bytes(64)),
            'uri' => $this->uri,
            'user_agent' => $this->user_agent,
            'ip' => $this->ip,
            'two_factor' => $this->two_factor,
            'two_factor_token' => $this->two_factor_token,
        ];

        return ($_SESSION[$this->field] ?? null) !== null;
    }

    /**
     * Establece el intervalo de revalidación (TTL) en segundos.
     *
     * Valores bajos aumentan la frecuencia de consultas a la fuente
     * autoritativa pero reducen la ventana de exposición tras una
     * eliminación global de sesiones; valores altos hacen lo contrario.
     * Es análogo al TTL de un registro DNS.
     *
     * @param int $seconds Segundos de vigencia antes de exigir revalidación.
     * @return self
     */
    public function set_revalidation_ttl(int $seconds): self {
        $this->revalidation_ttl = $seconds;
        return $this;
    }

    /**
     * Determina si la sesión de `$this->field` requiere ser revalidada.
     *
     * Devuelve `false` en dos casos distintos, sin diferenciarlos hacia
     * el llamador (ninguno de los dos amerita hacer nada):
     * - No existe una sesión válida en este campo.
     * - Existe, pero todavía está dentro del rango del TTL configurado.
     *
     * Solo devuelve `true` cuando existe una sesión válida **y** ya
     * transcurrió {@see self::$revalidation_ttl} segundos desde su
     * `timestamp`.
     *
     * Es `private` de forma deliberada: no se expone como una operación
     * independiente que el consumidor deba orquestar manualmente. En su
     * lugar, {@see self::mark_revalidated()} la usa internamente,
     * exponiendo hacia afuera una única operación autocontenida en vez de
     * obligar al consumidor a entender el mecanismo de TTL para usar la
     * clase correctamente.
     *
     * @return bool
     */
    private function needs_revalidation(): bool {
        $session = $this->get_session_data();

        if (!$session->is_valid_session) {
            return false;
        }

        /**
         * Calcula el tiempo transcurrido desde la última revalidación de la sesión.
         * Si el tiempo transcurrido es mayor o igual al TTL configurado, la sesión
         * debe ser revalidada.
         *
         * @var int $elapsed Tiempo transcurrido en segundos desde la última revalidación.
         */
        $elapsed = time() - $session->timestamp;
        return $elapsed >= $this->revalidation_ttl;
    }

    /**
     * Revalida la sesión de `$this->field`, renovando su `timestamp` al
     * momento actual — únicamente si {@see self::needs_revalidation()}
     * determina que corresponde hacerlo.
     *
     * Es una operación autocontenida: no exige que el consumidor llame
     * primero a `needs_revalidation()` y decida después si renovar; este
     * método hace ambas cosas internamente en un solo paso. Es `protected`
     * porque la decisión de invocarlo corresponde a la subclase concreta,
     * no a un controlador externo.
     *
     * Es, además, el "guardián" que usa {@see self::delete_all_sessions()}
     * en su implementación concreta para decidir si corresponde invocar
     * el callback inyectado por el consumidor: mientras la sesión esté
     * dentro del rango del TTL, ese callback no se ejecuta en absoluto,
     * evitando el costo de consultar la fuente externa en cada petición.
     *
     * @return bool `true` si la sesión requería revalidación y se
     * renovó; `false` si no era necesario (sesión inválida, o todavía
     * dentro del rango del TTL).
     */
    protected function mark_revalidated(): bool {

        if ($this->needs_revalidation()) {
            $_SESSION[$this->field]['timestamp'] = time();
            return true;
        }

        return false;
    }

    /**
     * Elimina los datos de la sesión de `$this->field`, si existen.
     *
     * Es `protected`: la subclase concreta la expone hacia el consumidor
     * bajo el nombre que considere más apropiado para su propia API
     * pública (p. ej. `logout()`), y también la usa internamente como
     * bloque de construcción dentro de su implementación de
     * {@see self::delete_all_sessions()}.
     *
     * @return bool `true` si existía una sesión válida y quedó
     * efectivamente eliminada de `$_SESSION`; `false` si no había
     * ninguna sesión válida que eliminar.
     */
    protected function delete_session_data(): bool {

        if ($this->get_session_data()->is_valid_session) {
            unset($_SESSION[$this->field]);
            return ($_SESSION[$this->field] ?? null) === null;
        }

        return false;
    }

    /**
     * Punto de extensión que la subclase concreta implementa para
     * eliminar (o no) las sesiones del usuario en todos sus dispositivos,
     * a partir de la configuración devuelta por `$fn`.
     *
     * Renombrado desde `revoke_all_sessions()`: el nombre anterior
     * sugería que el método siempre revoca de forma incondicional, pero
     * eso no refleja su comportamiento real. La *invocación* de `$fn` no
     * es incondicional: la implementación concreta debe condicionarla a
     * {@see self::mark_revalidated()} (o a su propio mecanismo de TTL),
     * de forma que `$fn` —y por tanto cualquier consulta costosa que el
     * consumidor haga dentro de ella— solo se ejecute cuando corresponde
     * revalidar, nunca en cada petición. Una vez invocada, lo que se hace
     * con el resultado (eliminar o no, y qué eliminar) depende por
     * completo de cómo el consumidor haya configurado el DTO que `$fn`
     * devuelve.
     *
     * `Auth` no consulta ninguna base de datos por sí misma, ni interpreta
     * el resultado de `$fn`: es la subclase concreta quien recibe ese
     * resultado y actúa en consecuencia, según lo que el propio consumidor
     * haya configurado mediante encadenamiento fluido en el DTO devuelto
     * por el callback — el mismo estilo de API expresiva usado en el
     * resto de la clase (`set_ip()->set_uri()->...`).
     *
     * @param callable $fn Función inyectada por el consumidor. Debe
     * devolver el DTO configurable que determina qué se elimina y bajo
     * qué condición; `Auth` nunca interpreta ese resultado por sí misma,
     * solo lo transporta hacia la subclase concreta, que es quien lo
     * ejecuta.
     * @return self
     */
    abstract protected function delete_all_sessions(callable $fn): self;

    /**
     * Punto de extensión que la subclase concreta implementa para crear
     * una sesión nueva en `$this->field`.
     *
     * Se declara `abstract` —en vez de que `Auth` provea una
     * implementación genérica, como ocurría antes con
     * `create_session_user()`— porque la subclase concreta puede
     * necesitar sincronizar estado adicional propio en el mismo momento
     * en que la sesión se crea (por ejemplo, refrescar un snapshot
     * cacheado de {@see SessionData} que la subclase mantenga para
     * exponer una API como `authenticated()`/`unauthenticated()`). `Auth`
     * no puede asumir de antemano si esa sincronización adicional existe
     * o no, así que delega la orquestación completa a la subclase, que
     * internamente puede apoyarse en {@see self::set_session_data()}
     * como bloque de construcción.
     *
     * @param array $data Los datos adicionales a almacenar en la sesión
     * (p. ej. identificador de usuario, roles).
     * @return bool `true` si la sesión se creó correctamente; `false` en
     * caso contrario (p. ej. si ya existía una sesión válida en este
     * campo).
     */
    abstract public function create_session_data(array $data): bool;
}
