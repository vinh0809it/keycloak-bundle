<?php

/**
 * Copyright (c) 2026 Vinh Vo. MIT License.
 */

declare(strict_types=1);

namespace Vinh0809it\KeycloakBundle;

use Vinh0809it\KeycloakBundle\Client\KeycloakClient;
use Vinh0809it\KeycloakBundle\Client\ServiceToken;
use Vinh0809it\KeycloakBundle\DependencyInjection\KeycloakAuthenticatorFactory;
use Vinh0809it\KeycloakBundle\DependencyInjection\ResolveRealmsPass;
use Vinh0809it\KeycloakBundle\Security\DevTokenHandler;
use Vinh0809it\KeycloakBundle\Security\LogoutTokenVerifier;
use Vinh0809it\KeycloakBundle\Security\RealmTokenHandlerFactory;
use Jose\Component\Core\AlgorithmManager;
use Vinh0809it\KeycloakBundle\Session\BrowserLogin;
use Vinh0809it\KeycloakBundle\Session\CookieOptions;
use Vinh0809it\KeycloakBundle\Session\SessionCookies;
use Symfony\Bundle\SecurityBundle\DependencyInjection\SecurityExtension;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use Symfony\Component\Security\Http\AccessToken\HeaderAccessTokenExtractor;

/**
 * Keycloak realms, declared once: trusting their tokens, and calling them.
 *
 * A realm is any OpenID provider with discovery: a Keycloak realm, or a service's own issuer of
 * legacy tokens. Each is declared by name under `realms`.
 *
 * Trusting tokens is a firewall's `keycloak` authenticator ({@see KeycloakAuthenticatorFactory}),
 * configured in security.yaml with what is the firewall's own: the realms it accepts, the resolver
 * per client, the cookie the token may also ride in. What is the realm's stays here.
 *
 *  - `keycloak.token_extractor.header`: the `Authorization: Bearer` header; and
 *    `keycloak.token_extractor.cookie.<firewall>`: the cookie a firewall's `cookie` names.
 *  - `keycloak.session_cookies`: when `session_cookies` is set, the {@see SessionCookies} a
 *    backend-for-frontend sets and clears the session with.
 *  - `keycloak.client.<name>`: a {@see KeycloakClient} of its realm per entry under
 *    `clients`, its `keycloak.browser_login.<name>` ({@see BrowserLogin}), and
 *    `keycloak.service_token.<name>` for one with a secret. Each autowires by name
 *    (`KeycloakClient $<name>Client`, `BrowserLogin $<name>Login`, `ServiceToken $<name>Token`),
 *    and by its bare type when it is the only one.
 *  - `keycloak.backchannel_logout`: when `backchannel_logout` is set, the {@see LogoutTokenVerifier}
 *    of the logout tokens its realm posts for its clients' sessions.
 *  - `dev_tokens`: bearers in front of every keycloak firewall's verifier, literal or with `{claim}`
 *    placeholders, answering with configured claims. Refused in `prod`.
 *
 * ```yaml
 * keycloak:
 *     realms:
 *         customers: { url: '%env(KEYCLOAK_BASE_URI)%', issuer: '%env(KEYCLOAK_ISSUER)%' }
 *     audience: my-api
 *     session_cookies:
 *         access: { name: app_at, domain: '%env(WEB_COOKIE_DOMAIN)%' }
 *         refresh: { name: app_rt, path: /web, same_site: strict }
 *     clients:
 *         service: { id: my-api, secret: '%env(MY_API_CLIENT_SECRET)%' }
 * ```
 */
final class KeycloakBundle extends AbstractBundle
{
    /** The environments `dev_tokens` may be set in. */
    public const DEV_TOKEN_ENVIRONMENTS = ['dev', 'test'];

    /*
     * The ids of the services this bundle registers. A prefix ending in a dot takes the firewall's
     * or client's name after it.
     */

    /** + firewall name: the `keycloak` authenticator. */
    public const AUTHENTICATOR = 'keycloak.authenticator.';
    /** + firewall name: the firewall's `oidc` access-token handler. */
    public const TOKEN_HANDLER = 'keycloak.token_handler.';
    /** + firewall name: the firewall's user provider. */
    public const USER_PROVIDER = 'keycloak.user_provider.';
    /** + firewall name: the dev-token decorator of the firewall's handler. */
    public const DEV_TOKEN_HANDLER = 'keycloak.dev_token_handler.';
    /** + client name: the {@see KeycloakClient}. */
    public const CLIENT = 'keycloak.client.';
    /** + client name: the confidential client's {@see ServiceToken}. */
    public const SERVICE_TOKEN = 'keycloak.service_token.';
    public const TOKEN_EXTRACTOR_HEADER = 'keycloak.token_extractor.header';
    /** + `.` and the firewall name: the extractor of the cookie that firewall's `cookie` names. */
    public const TOKEN_EXTRACTOR_COOKIE = 'keycloak.token_extractor.cookie';
    public const SESSION_COOKIES = 'keycloak.session_cookies';
    public const BROWSER_LOGIN = 'keycloak.browser_login.';
    public const SIGNATURE_ALGORITHMS = 'keycloak.signature_algorithms';
    public const HTTP_CLIENT = 'keycloak.http_client';
    public const DISCOVERY_CACHE = 'keycloak.discovery_cache';
    public const BACKCHANNEL_LOGOUT = 'keycloak.backchannel_logout';

    /** What {@see ResolveRealmsPass} completes the firewalls' handlers with. */
    public const REALMS_PARAMETER = '.keycloak.realms';
    public const AUDIENCE_PARAMETER = '.keycloak.audience';
    public const DEV_TOKENS_PARAMETER = '.keycloak.dev_tokens';
    public const PER_ISSUER_KEYS_PARAMETER = '.keycloak.per_issuer_keys';
    public const LEEWAY_PARAMETER = '.keycloak.leeway';
    public const ENFORCE_AT_JWT_TYPE_PARAMETER = '.keycloak.enforce_at_jwt_type';

    /** Where a firewall's handler caches its realms' discovered configuration and keys. */
    public static function discoveryCacheKey(string $firewall): string
    {
        return self::TOKEN_HANDLER.$firewall.'.oidc_configuration';
    }

    /**
     * The realm $name names, or the only one declared when $name is null.
     *
     * @param array<string, array{url: string, issuer: ?string}> $realms
     */
    public static function realmName(array $realms, ?string $name, string $path): string
    {
        if (null === $name) {
            if (1 !== \count($realms)) {
                throw new InvalidConfigurationException(\sprintf('%s must name its realm: %s.', $path, [] === $realms ? 'none is declared under keycloak' : 'several are declared'));
            }

            return (string) array_key_first($realms);
        }
        if (!isset($realms[$name])) {
            throw new InvalidConfigurationException(\sprintf('%s names the realm "%s", which keycloak does not declare.', $path, $name));
        }

        return $name;
    }

    public function build(ContainerBuilder $container): void
    {
        $security = $container->hasExtension('security') ? $container->getExtension('security') : null;
        if (!$security instanceof SecurityExtension) {
            throw new \LogicException('KeycloakBundle needs SecurityBundle, enabled in config/bundles.php.');
        }
        $security->addAuthenticatorFactory(new KeycloakAuthenticatorFactory());
        $container->addCompilerPass(new ResolveRealmsPass());
    }

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->arrayNode('realms')
                    ->info('Realms by name: every OpenID provider whose tokens a firewall accepts or whose clients this service calls as.')
                    ->normalizeKeys(false)
                    ->useAttributeAsKey('name')
                    ->arrayPrototype()
                        ->children()
                            ->scalarNode('url')
                                ->info('The realm URL this service reaches it at. A trailing slash is optional.')
                                ->isRequired()
                                ->cannotBeEmpty()
                            ->end()
                            ->scalarNode('issuer')
                                ->info('The realm URL as tokens name it in `iss` and browsers reach it at, when it differs from `url`.')
                                ->defaultNull()
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->scalarNode('audience')
                    ->info('The `aud` a token must carry to be accepted, for every keycloak firewall that does not set its own.')
                    ->defaultNull()
                ->end()
                ->integerNode('leeway')
                    ->info('Seconds of clock difference tolerated on `exp`, `nbf` and `iat`, for every keycloak firewall that does not set its own. Needs symfony/security-http 8.2 to be other than 0.')
                    ->min(0)
                    ->defaultValue(0)
                ->end()
                ->booleanNode('enforce_at_jwt_type')
                    ->info('Whether an access token\'s `typ` header must be `at+jwt` (RFC 9068), for every keycloak firewall that does not set its own. Keycloak sends `JWT` unless the client asks for `at+jwt`. Needs symfony/security-http 8.2 to be true.')
                    ->defaultFalse()
                ->end()
                ->arrayNode('algorithms')
                    ->info('Signature algorithms accepted on access tokens.')
                    ->enumPrototype()->values(RealmTokenHandlerFactory::ALGORITHMS)->end()
                    ->defaultValue(['RS256'])
                    ->requiresAtLeastOneElement()
                ->end()
                ->scalarNode('discovery_cache')
                    ->info('Cache pool holding the realms\' discovered configuration and keys.')
                    ->defaultValue('cache.app')
                ->end()
                ->scalarNode('http_client')
                    ->info('HTTP client service for discovery and every client below.')
                    ->defaultValue('http_client')
                ->end()
                ->arrayNode('dev_tokens')
                    ->info('Bearer => the claims it stands for (sub defaults to the bearer), on every keycloak firewall; {name} placeholders match any text and set that claim, e.g. "{azp}~{sub}". Never in prod.')
                    ->normalizeKeys(false)
                    ->useAttributeAsKey('token')
                    ->variablePrototype()
                        ->beforeNormalization()->ifNull()->then(static fn (): array => [])->end()
                        ->validate()
                            ->ifTrue(static fn (mixed $claims): bool => !\is_array($claims))
                            ->thenInvalid('A dev token stands for a map of claims, got %s.')
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('session_cookies')
                    ->info('The cookies this service keeps a browser\'s session in, as a backend-for-frontend; registers keycloak.session_cookies. A firewall reads the access one when its `cookie` names it.')
                    ->canBeUnset()
                    ->children()
                        ->append(self::cookieNode('access', '/', 'lax')->isRequired())
                        ->append(self::cookieNode('refresh', null, 'strict')
                            ->canBeUnset()
                            ->children()
                                ->scalarNode('session_lifetime')
                                    ->info('Seconds a refresh token Keycloak gives no expiry (refresh_expires_in 0) is kept; null for a browser-session cookie.')
                                    ->defaultValue(1209600)
                                    ->validate()
                                        ->ifTrue(static fn (mixed $v): bool => null !== $v && !(\is_string($v) && str_starts_with($v, '%env(')) && (!\is_int($v) || $v <= 0))
                                        ->thenInvalid('session_lifetime must be a positive number of seconds, or null.')
                                    ->end()
                                ->end()
                            ->end())
                    ->end()
                ->end()
                ->arrayNode('backchannel_logout')
                    ->info('Follow sessions that end at the realm (OpenID Connect Back-Channel Logout): registers keycloak.backchannel_logout, the LogoutTokenVerifier of the logout tokens it posts. The route is the app\'s.')
                    ->canBeUnset()
                    ->children()
                        ->scalarNode('realm')
                            ->info('The realm whose logout tokens are verified; may be left out when only one realm is declared.')
                            ->defaultNull()
                        ->end()
                        ->arrayNode('clients')
                            ->info('The client ids whose sessions are followed: a logout token is accepted only when its "aud" names one. Each needs "Backchannel logout session required" on, for the "sid".')
                            ->isRequired()
                            ->requiresAtLeastOneElement()
                            ->scalarPrototype()->cannotBeEmpty()->end()
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('clients')
                    ->info('Keycloak clients this service calls a realm as; registers keycloak.client.<name> and keycloak.browser_login.<name>, and keycloak.service_token.<name> for a confidential one.')
                    ->normalizeKeys(false)
                    ->useAttributeAsKey('name')
                    ->arrayPrototype()
                        ->children()
                            ->scalarNode('realm')
                                ->info('The realm the client belongs to; may be left out when only one realm is declared.')
                                ->defaultNull()
                            ->end()
                            ->scalarNode('id')
                                ->info('The Keycloak client id. Defaults to the entry\'s name.')
                                ->defaultNull()
                            ->end()
                            ->scalarNode('secret')
                                ->info('The client secret; leave unset for a public client.')
                                ->defaultNull()
                            ->end()
                            ->scalarNode('token_cache')
                                ->info('Cache pool sharing the service token across requests and workers (cache.app, say); unset, it lives only as long as the service.')
                                ->defaultNull()
                            ->end()
                            ->arrayNode('browser_login')
                                ->info('The browser login keycloak.browser_login.<name> runs as this client.')
                                ->addDefaultsIfNotSet()
                                ->children()
                                    ->arrayNode('return_origins')
                                        ->info('Origins (https://web.example.com, or https://*.example.com for its subdomains) a login may return to besides this app\'s own paths.')
                                        ->scalarPrototype()->end()
                                    ->end()
                                    ->arrayNode('cookie')
                                        ->info('The cookie that keeps a login in between its start and its callback.')
                                        ->addDefaultsIfNotSet()
                                        ->children()
                                            ->scalarNode('name')
                                                ->info('Defaults to keycloak_login_<name>.')
                                                ->defaultNull()
                                            ->end()
                                            ->scalarNode('path')
                                                ->info('Must cover the callback route.')
                                                ->defaultValue('/')
                                            ->end()
                                            ->scalarNode('domain')
                                                ->info('Empty or unset: host-only.')
                                                ->defaultNull()
                                            ->end()
                                        ->end()
                                    ->end()
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
            ->end();
    }

    /**
     * @param array{
     *     realms: array<string, array{url: string, issuer: ?string}>,
     *     audience: ?string,
     *     leeway: int,
     *     enforce_at_jwt_type: bool,
     *     algorithms: list<string>,
     *     discovery_cache: string,
     *     http_client: string,
     *     dev_tokens: array<string, array<string, mixed>>,
     *     backchannel_logout?: array{realm: ?string, clients: list<string>},
     *     session_cookies?: array{access: array{name: string, path: string, domain: ?string, same_site: string}, refresh?: array{name: string, path: string, domain: ?string, same_site: string, session_lifetime: ?int}},
     *     clients: array<string, array{realm: ?string, id: ?string, secret: ?string, token_cache: ?string, browser_login: array{return_origins: list<string>, cookie: array{name: ?string, path: string, domain: ?string}}}>
     * } $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $realms = $config['realms'];
        if ([] !== $config['dev_tokens'] && (!\in_array($builder->getParameter('kernel.environment'), self::DEV_TOKEN_ENVIRONMENTS, true) || !$builder->getParameter('kernel.debug'))) {
            throw new InvalidConfigurationException(\sprintf('keycloak.dev_tokens can only be set in the %s environments, with debug on.', implode(' and ', self::DEV_TOKEN_ENVIRONMENTS)));
        }
        foreach (array_keys($config['dev_tokens']) as $token) {
            $placeholders = DevTokenHandler::placeholders((string) $token);
            foreach ($placeholders as $placeholder) {
                if (1 !== preg_match('/^[A-Za-z_]\w{0,31}$/', $placeholder)) {
                    throw new InvalidConfigurationException(\sprintf('keycloak.dev_tokens."%s": a placeholder is a claim name of at most 32 letters, digits and "_", not starting with a digit.', $token));
                }
            }
            if (\count($placeholders) !== \count(array_unique($placeholders))) {
                throw new InvalidConfigurationException(\sprintf('keycloak.dev_tokens."%s" names a placeholder twice.', $token));
            }
            if ([] !== $placeholders && !DevTokenHandler::isSafePattern((string) $token)) {
                throw new InvalidConfigurationException(\sprintf('keycloak.dev_tokens."%s": a pattern needs a character a JWT never holds outside its placeholders (anything but letters, digits, "-", "_" and "."), e.g. "{azp}~{sub}", or it could take a real token.', $token));
            }
        }

        $builder->setParameter(self::REALMS_PARAMETER, $realms);
        $builder->setParameter(self::AUDIENCE_PARAMETER, $config['audience']);
        $builder->setParameter(self::LEEWAY_PARAMETER, $config['leeway']);
        $builder->setParameter(self::ENFORCE_AT_JWT_TYPE_PARAMETER, $config['enforce_at_jwt_type']);
        $builder->setParameter(self::DEV_TOKENS_PARAMETER, $config['dev_tokens']);
        $builder->setParameter(self::PER_ISSUER_KEYS_PARAMETER, RealmTokenHandlerFactory::perIssuerKeys());

        $builder->setAlias(self::HTTP_CLIENT, $config['http_client']);
        $builder->setAlias(self::DISCOVERY_CACHE, $config['discovery_cache']);
        // Symfony's own algorithm manager for the `oidc` handler (SecurityBundle).
        $builder->register(self::SIGNATURE_ALGORITHMS, AlgorithmManager::class)
            ->setFactory([RealmTokenHandlerFactory::class, 'algorithms'])
            ->setArguments([$config['algorithms']]);

        $builder->register(self::TOKEN_EXTRACTOR_HEADER, HeaderAccessTokenExtractor::class);
        if (isset($config['session_cookies'])) {
            $access = $config['session_cookies']['access'];
            $refresh = $config['session_cookies']['refresh'] ?? null;
            $builder->register(self::SESSION_COOKIES, SessionCookies::class)
                ->setArguments([
                    self::cookieOptions($access),
                    null !== $refresh ? self::cookieOptions($refresh) : null,
                    $refresh['session_lifetime'] ?? null,
                ]);
            $builder->setAlias(SessionCookies::class, self::SESSION_COOKIES);
        }

        if (isset($config['backchannel_logout'])) {
            $logout = $config['backchannel_logout'];
            $builder->register(self::BACKCHANNEL_LOGOUT, LogoutTokenVerifier::class)
                ->setFactory([LogoutTokenVerifier::class, 'create'])
                ->setArguments([
                    new Reference(self::SIGNATURE_ALGORITHMS),
                    new Reference(self::HTTP_CLIENT),
                    new Reference(self::DISCOVERY_CACHE),
                    $realms[self::realmName($realms, $logout['realm'], 'keycloak.backchannel_logout')],
                    array_values(array_unique($logout['clients'])),
                    $config['leeway'],
                    new Reference('logger', ContainerInterface::NULL_ON_INVALID_REFERENCE),
                ]);
            $builder->setAlias(LogoutTokenVerifier::class, self::BACKCHANNEL_LOGOUT);
        }

        foreach ($config['clients'] as $name => $client) {
            $realm = $realms[self::realmName($realms, $client['realm'], 'keycloak.clients.'.$name)];
            $builder->register(self::CLIENT.$name, KeycloakClient::class)
                ->setArguments([
                    new Reference(self::HTTP_CLIENT),
                    $realm['url'],
                    $client['id'] ?? $name,
                    $client['secret'],
                    $realm['issuer'],
                ]);

            $builder->register(self::BROWSER_LOGIN.$name, BrowserLogin::class)
                ->setArguments([
                    new Reference(self::CLIENT.$name),
                    new Definition(CookieOptions::class, [
                        $client['browser_login']['cookie']['name'] ?? 'keycloak_login_'.$name,
                        $client['browser_login']['cookie']['path'],
                        $client['browser_login']['cookie']['domain'],
                        'lax',
                    ]),
                    '%kernel.secret%',
                    $client['browser_login']['return_origins'],
                ]);

            if (null !== $client['secret']) {
                $builder->register(self::SERVICE_TOKEN.$name, ServiceToken::class)
                    ->setArguments([
                        '$client' => new Reference(self::CLIENT.$name),
                        '$cache' => null !== $client['token_cache'] ? new Reference($client['token_cache']) : null,
                        '$cacheKey' => self::SERVICE_TOKEN.$name,
                    ]);
            }

            self::aliasForArgument($builder, self::CLIENT.$name, KeycloakClient::class, $name.'Client');
            self::aliasForArgument($builder, self::BROWSER_LOGIN.$name, BrowserLogin::class, $name.'Login');
            if (null !== $client['secret']) {
                self::aliasForArgument($builder, self::SERVICE_TOKEN.$name, ServiceToken::class, $name.'Token');
            }
        }

        // The one client, or the one confidential client, also answers to its bare type.
        if (1 === \count($config['clients'])) {
            $name = (string) array_key_first($config['clients']);
            $builder->setAlias(KeycloakClient::class, self::CLIENT.$name);
            $builder->setAlias(BrowserLogin::class, self::BROWSER_LOGIN.$name);
        }
        $confidential = array_keys(array_filter($config['clients'], static fn (array $client): bool => null !== $client['secret']));
        if (1 === \count($confidential)) {
            $builder->setAlias(ServiceToken::class, self::SERVICE_TOKEN.$confidential[0]);
        }
    }

    /**
     * `Type $<name>` for autowiring, e.g. `KeycloakClient $webClient`; none for a name autowiring
     * cannot spell, one not starting with a letter.
     */
    private static function aliasForArgument(ContainerBuilder $builder, string $id, string $type, string $name): void
    {
        if (1 === preg_match('/^[a-zA-Z_\x7f-\xff]/', $name)) {
            $builder->registerAliasForArgument($id, $type, $name);
        }
    }

    /**
     * @param string|null $path the default path; null makes it required
     */
    private static function cookieNode(string $name, ?string $path, string $sameSite): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition($name);
        $node->children()
            ->scalarNode('name')->isRequired()->cannotBeEmpty()->end()
            ->scalarNode('domain')
                ->info('Empty or unset: host-only.')
                ->defaultNull()
            ->end()
            ->scalarNode('same_site')
                ->defaultValue($sameSite)
                ->validate()
                    ->ifTrue(static fn (mixed $v): bool => !\in_array(strtolower((string) $v), ['lax', 'strict', 'none'], true))
                    ->thenInvalid('same_site must be lax, strict or none, got %s.')
                ->end()
            ->end();
        $pathNode = $node->children()->scalarNode('path');
        null === $path
            ? $pathNode->info('Only the routes that read the cookie: those that refresh and end the session.')->isRequired()->cannotBeEmpty()
            : $pathNode->defaultValue($path);

        return $node;
    }

    /**
     * @param array{name: string, path: string, domain: ?string, same_site: string} $cookie
     */
    private static function cookieOptions(array $cookie): Definition
    {
        return new Definition(CookieOptions::class, [$cookie['name'], $cookie['path'], $cookie['domain'], $cookie['same_site']]);
    }
}
