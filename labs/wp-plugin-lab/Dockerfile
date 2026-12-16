# Build from repository root:
#   docker build -f labs/wp-plugin-lab/Dockerfile -t vuln-hybrid/wp-plugin-lab:1.0 .
FROM php:8.3-apache

ENV APACHE_RUN_DIR=/tmp/apache2 \
    APACHE_LOCK_DIR=/tmp/apache2/lock \
    APACHE_PID_FILE=/tmp/apache2/apache2.pid \
    APACHE_LOG_DIR=/tmp/apache2/log \
    APACHE_RUN_USER=lab \
    APACHE_RUN_GROUP=lab

# Install minimal tools, enable mod_rewrite, and verify built-in SQLite PDO support.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && php -m | grep -qi '^pdo_sqlite$' \
    && a2enmod rewrite \
    && a2disconf other-vhosts-access-log \
    && sed -i -E 's/^(User|Group) /# \1 /' /etc/apache2/apache2.conf

# Create non-root lab user matching Module 3 container hardening (10001:10001).
RUN groupadd -g 10001 lab && useradd -u 10001 -g lab -M -s /usr/sbin/nologin lab

# Download and unpack official WordPress core directly into /var/www/html.
RUN rm -rf /var/www/html/* \
    && curl -fsSL https://wordpress.org/latest.tar.gz -o /tmp/wordpress.tar.gz \
    && tar -xzf /tmp/wordpress.tar.gz --strip-components=1 -C /var/www/html \
    && rm -f /tmp/wordpress.tar.gz \
    && rm -rf /var/www/html/wp-content/plugins/akismet /var/www/html/wp-content/plugins/hello.php

# Install official SQLite Database Integration plugin and configure db.php drop-in.
RUN curl -fsSL https://downloads.wordpress.org/plugin/sqlite-database-integration.latest-stable.zip -o /tmp/sqlite.zip \
    && unzip -q /tmp/sqlite.zip -d /var/www/html/wp-content/plugins/ \
    && rm -f /tmp/sqlite.zip \
    && cp /var/www/html/wp-content/plugins/sqlite-database-integration/db.copy /var/www/html/wp-content/db.php \
    && sed -i "s|{SQLITE_IMPLEMENTATION_FOLDER_PATH}|/var/www/html/wp-content/plugins/sqlite-database-integration|g" /var/www/html/wp-content/db.php \
    && sed -i "s|{SQLITE_PLUGIN}|sqlite-database-integration/load.php|g" /var/www/html/wp-content/db.php

# Configure non-root Apache (port 8080, /tmp runtime dirs, stdout/stderr logs) and PHP 8.3.
COPY labs/wp-plugin-lab/config/ports.conf /etc/apache2/ports.conf
COPY labs/wp-plugin-lab/config/000-default.conf /etc/apache2/sites-available/000-default.conf
COPY labs/wp-plugin-lab/config/99-nonroot.conf /etc/apache2/conf-available/99-nonroot.conf
COPY labs/wp-plugin-lab/config/99-lab.ini /usr/local/etc/php/conf.d/99-lab.ini
RUN a2enconf 99-nonroot

# Install WordPress config, health endpoint, seed DB, and target-plugin mount point.
COPY labs/wp-plugin-lab/config/wp-config.php /var/www/html/wp-config.php
COPY labs/wp-plugin-lab/scripts/health.php /var/www/html/health.php
COPY labs/wp-plugin-lab/scripts/seed-wp.php /tmp/seed-wp.php
RUN mkdir -p /opt/wp-seed /var/www/html/wp-content/mu-plugins /var/www/html/wp-content/plugins/target-plugin /var/www/html/wp-content/uploads \
    && WP_SQLITE_DB_DIR=/opt/wp-seed/ php /tmp/seed-wp.php \
    && rm -f /tmp/seed-wp.php \
    && test -s /opt/wp-seed/wp.sqlite

# Install non-root startup entrypoint, DB error telemetry mu-plugin, and dynamic plugin activator.
COPY labs/wp-plugin-lab/scripts/db-error-telemetry.php /var/www/html/wp-content/mu-plugins/db-error-telemetry.php
COPY labs/wp-plugin-lab/scripts/activate-target-plugin.php /usr/local/bin/activate-target-plugin.php
COPY labs/wp-plugin-lab/scripts/entrypoint.sh /usr/local/bin/wp-plugin-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/wp-plugin-entrypoint.sh \
    && chmod 755 /usr/local/bin/wp-plugin-entrypoint.sh \
    && chmod 644 /usr/local/bin/activate-target-plugin.php /var/www/html/wp-content/mu-plugins/db-error-telemetry.php \
    && chown -R 10001:10001 /var/www/html /opt/wp-seed

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/wp-plugin-entrypoint.sh"]
