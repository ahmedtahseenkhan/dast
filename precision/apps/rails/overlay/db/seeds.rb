alice = User.find_or_create_by!(email_address: "alice@example.com") { |u| u.password = "Precision-Pass-1" }
bob = User.find_or_create_by!(email_address: "bob@example.com") { |u| u.password = "Precision-Pass-2" }
Order.delete_all
(1..60).each do |i|
  Order.create!(user: i.odd? ? alice : bob, public_id: SecureRandom.uuid, customer: "Customer #{i}",
                status: Order::STATUSES[i % 3], placed: Date.new(2026, 1, 1) + (i * 5))
end
