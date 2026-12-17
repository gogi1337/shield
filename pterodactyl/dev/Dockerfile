# Development image for the shield panel extension: a Pterodactyl 2.0 panel
# checkout (mounted at /panel) runs here with `php artisan serve`, and the
# extension is built, tested and packed with the panel's own commands.
FROM php:8.4-cli-bookworm

# npm 11: npm 10 crashes resolving the extension's peer set (arborist "edgesOut" on null).

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git unzip mariadb-client \
        libfreetype6-dev libjpeg62-turbo-dev libpng-dev libwebp-dev libicu-dev libzip-dev \
    && docker-php-ext-configure gd --with-freetype --with-jpeg --with-webp \
    && docker-php-ext-install -j"$(nproc)" bcmath gd intl pcntl pdo_mysql zip \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g npm@11 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer
ENV COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_CACHE_DIR=/cache/composer npm_config_cache=/cache/npm
WORKDIR /panel
