class Order < ApplicationRecord
  belongs_to :user
  STATUSES = %w[open shipped closed].freeze
end
