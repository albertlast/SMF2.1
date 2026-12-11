<?php

/**
 * Simple Machines Forum (SMF)
 *
 * @package SMF
 * @author Simple Machines https://www.simplemachines.org
 * @copyright 2026 Simple Machines and individual contributors
 * @license https://www.simplemachines.org/about/smf/license.php BSD
 *
 * @version 3.0 Alpha 4
 */

declare(strict_types=1);

namespace SMF\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SMF\Authentication\OidcClient;
use SMF\Authentication\Provider;

#[CoversClass(OidcClient::class)]
final class OidcTokenValidationTest extends TestCase
{
	public function testClaimsAndAuthenticationFreshness(): void
	{
		$provider = new Provider();
		$provider->issuer = 'https://issuer.example';
		$provider->client_id = 'forum';
		$client = new OidcClient($provider);
		$check = new \ReflectionMethod($client, 'claimsAreAcceptable');
		$now = time();
		$state = ['nonce' => 'expected', 'created' => $now - 5, 'force_login' => true];
		$claims = [
			'iss' => $provider->issuer,
			'sub' => 'member',
			'aud' => 'forum',
			'exp' => $now + 300,
			'iat' => $now,
			'nonce' => 'expected',
			'auth_time' => $now,
		];

		$this->assertTrue($check->invoke($client, $claims, $state));

		foreach ([
			['auth_time' => null],
			['auth_time' => $now - 600],
			['auth_time' => $now + 600],
			['iss' => $provider->issuer . '/'],
			['sub' => []],
			['aud' => ['forum', 'another']],
			['azp' => 'another'],
			['iat' => null],
			['iat' => $now + 600],
			['exp' => (string) ($now + 300)],
			['exp' => $now - 600],
			['nbf' => $now + 600],
			['nonce' => 'different'],
		] as $invalid) {
			$this->assertFalse($check->invoke($client, array_replace($claims, $invalid), $state));
		}

		unset($claims['auth_time']);
		$this->assertFalse($check->invoke($client, $claims, $state));
		$state['force_login'] = false;
		$this->assertTrue($check->invoke($client, $claims, $state));
		$state['nonce'] = '';
		$claims['nonce'] = '';
		$this->assertFalse($check->invoke($client, $claims, $state));
	}

	public function testHttpsEndpoints(): void
	{
		$check = new \ReflectionMethod(OidcClient::class, 'isHttpsEndpoint');

		$this->assertTrue($check->invoke(null, 'https://issuer.example/token'));
		$this->assertFalse($check->invoke(null, 'http://issuer.example/token'));
		$this->assertFalse($check->invoke(null, 'https://user@issuer.example/token'));
		$this->assertFalse($check->invoke(null, 'https://issuer.example/token#fragment'));
		$this->assertFalse($check->invoke(null, null));
	}

	public function testTokenFormat(): void
	{
		$payload = OidcClient::base64UrlEncode('{"sub":"member"}');
		$header = OidcClient::base64UrlEncode('{"alg":"RS256"}');
		$signature = OidcClient::base64UrlEncode('example');

		$this->assertSame(['sub' => 'member'], OidcClient::decodeIdToken($header . '.' . $payload . '.' . $signature));
		$this->assertNull(OidcClient::decodeIdToken(OidcClient::base64UrlEncode('{"alg":"none"}') . '.' . $payload . '.'));
		$this->assertNull(OidcClient::decodeIdToken($header . '.' . $payload . '.!'));
	}
}
