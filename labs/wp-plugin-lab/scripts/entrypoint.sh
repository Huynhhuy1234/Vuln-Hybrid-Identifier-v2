#!/bin/sh
set -eu

mkdir -p /tmp/apache2 /tmp/apache2/lock /tmp/apache2/log /tmp/wp-db /tmp/php-tmp /tmp/php-sessions

if [ ! -f /tmp/wp-db/wp.sqlite ]; then
    cp /opt/wp-seed/wp.sqlite /tmp/wp-db/wp.sqlite
    chmod 600 /tmp/wp-db/wp.sqlite
fi

if [ -d /var/www/html/wp-content/plugins/target-plugin ]; then
    WP_SQLITE_DB_DIR=/tmp/wp-db/ php /usr/local/bin/activate-target-plugin.php || true
fi

exec apache2 -DFOREGROUND
