# `rails new` and the framework's own authentication generator, as the guides say;
# then the orders area. Production mode.
FROM ruby:3.4-slim
RUN apt-get update -qq && apt-get install -y --no-install-recommends build-essential git \
    libyaml-dev libsqlite3-dev sqlite3 && rm -rf /var/lib/apt/lists/*
RUN gem install rails --no-document
WORKDIR /app
RUN rails new . --database=sqlite3 --skip-git --skip-docker --skip-kamal --skip-thruster \
      --skip-ci --skip-rubocop --skip-brakeman --skip-test --skip-system-test --skip-solid \
      --skip-action-cable --skip-action-text --skip-action-mailbox --skip-active-storage \
 && bin/rails generate authentication \
 && bundle install
COPY overlay/ /app/
# Served over plain http on 127.0.0.1 for the suite: the production defaults that
# require TLS (force_ssl, assume_ssl) are the only change from `rails new`.
RUN sed -i 's/^\(\s*\)config.force_ssl = true/\1config.force_ssl = false/; s/^\(\s*\)config.assume_ssl = true/\1config.assume_ssl = false/' config/environments/production.rb \
 && grep -n "force_ssl\|assume_ssl" config/environments/production.rb \
 && SECRET_KEY_BASE_DUMMY=1 RAILS_ENV=production bin/rails assets:precompile
ENV RAILS_ENV=production RAILS_LOG_TO_STDOUT=1
EXPOSE 3000
CMD ["sh", "-c", "bin/rails db:prepare && bin/rails db:seed && exec bin/rails server -b 0.0.0.0 -p 3000"]
