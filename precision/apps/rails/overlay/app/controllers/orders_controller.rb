# Orders, the Rails way: strong parameters, scoped to Current.user, typed parsing.
class OrdersController < ApplicationController
  def index
    @filters = filters
    @orders = @filters ? scoped(@filters).order(:id).limit(20).offset((page - 1) * 20) : Order.none
  end

  def show
    @order = owned
  end

  def edit
    @order = owned
  end

  def update
    @order = owned
    @order.update!(note: params.require(:order).permit(:note)[:note].to_s.first(500))
    redirect_to order_path(@order)
  end

  def search
    @q = params[:q].to_s.first(100)
    @results = @q.present? ? Current.user.orders.where("customer LIKE ?", "%#{Order.sanitize_sql_like(@q)}%").limit(20) : []
  end

  def data
    f = filters
    limit = Integer(params.fetch(:limit, 20), exception: false)
    offset = Integer(params.fetch(:offset, 0), exception: false)
    unless f && limit&.between?(1, 100) && offset&.between?(0, 10_000)
      return render json: { error: "Invalid parameters" }, status: :bad_request
    end
    items = scoped(f).order(:id).limit(limit).offset(offset).select(:public_id, :customer, :status, :placed)
    render json: { items: items.map { |o| o.slice(:public_id, :customer, :status, :placed) } }
  end

  private

  def owned
    Current.user.orders.find(params[:id])
  end

  def page
    [[Integer(params.fetch(:page, 1), exception: false) || 1, 1].max, 1000].min
  end

  def filters
    f = params.permit(:q, :status, :from, :to).to_h.transform_values(&:to_s)
    return nil if f["q"].to_s.length > 100 || (f["status"].present? && !Order::STATUSES.include?(f["status"]))
    %w[from to].each do |k|
      next if f[k].blank?
      f[k] = Date.iso8601(f[k])
    rescue Date::Error, ArgumentError # Ruby 3.4 refuses date strings over 128 characters
      return nil
    end
    f
  end

  def scoped(f)
    rel = Current.user.orders
    rel = rel.where("customer LIKE ?", "%#{Order.sanitize_sql_like(f['q'])}%") if f["q"].present?
    rel = rel.where(status: f["status"]) if f["status"].present?
    rel = rel.where(placed: f["from"]..) if f["from"].present?
    rel = rel.where(placed: ..f["to"]) if f["to"].present?
    rel
  end
end
