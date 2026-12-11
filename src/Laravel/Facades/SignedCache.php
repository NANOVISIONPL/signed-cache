<?php

namespace Nanovision\SignedCache\Laravel\Facades;

use Illuminate\Support\Facades\Facade;
use Nanovision\SignedCache\SignedCache as BaseSignedCache;

final class SignedCache extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return BaseSignedCache::class;
    }
}
