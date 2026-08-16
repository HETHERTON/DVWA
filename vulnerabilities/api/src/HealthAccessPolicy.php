<?php

namespace Src;

final class HealthAccessPolicy
{
	public static function allowsConnectivity($isLoggedIn, $securityLevel) {
		return $isLoggedIn === true && $securityLevel === 'high';
	}
}
