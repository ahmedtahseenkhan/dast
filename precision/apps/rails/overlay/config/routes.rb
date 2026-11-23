Rails.application.routes.draw do
  resource :session
  resources :passwords, param: :token
  resources :orders, only: %i[index show edit update] do
    collection do
      get :search
      get :data
    end
  end
  get "up" => "rails/health#show", as: :rails_health_check
  root "orders#index"
end
