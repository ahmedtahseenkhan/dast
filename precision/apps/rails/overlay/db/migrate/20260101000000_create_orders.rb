class CreateOrders < ActiveRecord::Migration[8.0]
  def change
    create_table :orders do |t|
      t.references :user, null: false, foreign_key: true
      t.string :public_id, null: false, index: { unique: true }
      t.string :customer, null: false
      t.string :status, null: false
      t.date :placed, null: false
      t.text :note
      t.timestamps
    end
  end
end
