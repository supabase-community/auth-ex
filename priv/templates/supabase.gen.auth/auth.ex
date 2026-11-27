defmodule <%= inspect auth_module %> do
  use <%= inspect web_module %>, :verified_routes

  import Phoenix.Controller
  import Plug.Conn

  alias Supabase.Auth
  alias Supabase.Auth.Admin
  alias Supabase.Auth.Session
  alias Supabase.Auth.User

  # Make the remember me cookie valid for 60 days.
  # If you want bump or reduce this value, also change
  # the token expiry itself in #{User} Token.
  @max_age 60 * 60 * 24 * 60
  @remember_me_cookie "_<%= web_app_name %>_user_remember_me"
  @remember_me_options [sign: true, max_age: @max_age, same_site: "Lax"]

  @extra_login_doc """
  It renews the session ID and clears the whole session
  to avoid fixation attacks. See the renew_session
  function to customize this behaviour.

  It also sets a `:live_socket_id` key in the session,
  so LiveView sessions are identified and automatically
  disconnected on log out. The line can be safely removed
  if you are not using LiveView.
  """

<%= if "password" in strategy do %>
  @doc "Logs the User in using the password strategy.\n" <> @extra_login_doc
  def log_in_user_with_password(conn, %Supabase.Client{} = client, params \\ %{}) do
    client
    |> Auth.sign_in_with_password(params)
    |> login_with_session(conn, client, params)
  end
<% end %>

<%= if "otp" in strategy do %>
  @doc """
  Requests an OTP without creating an authenticated session.

  Returns `{:ok, conn}` with the incoming connection unchanged. Auth errors are returned unchanged.
  Use `verify_otp_and_log_in/3` to authenticate after the OTP is verified.
  """
  def log_in_user_with_otp(conn, %Supabase.Client{} = client, params \\ %{}) do
    client
    |> Auth.sign_in_with_otp(params)
    |> return_otp_result(conn)
  end

  @doc "Verifies an OTP token and logs the user in.\n" <> @extra_login_doc
  def verify_otp_and_log_in(conn, %Supabase.Client{} = client, params) do
    client
    |> Auth.verify_otp(params)
    |> login_with_session(conn, client, params)
  end
<% end %>

<%= if "sso" in strategy do %>
  @doc """
  Starts an SSO flow and redirects externally to the URL returned by Supabase.

  Returns `{:ok, conn}` without creating a session. Auth errors are returned unchanged.
  """
  def log_in_user_with_sso(conn, %Supabase.Client{} = client, params \\ %{}) do
    client
    |> Auth.sign_in_with_sso(params)
    |> redirect_sso(conn)
  end
<% end %>

<%= if "id_token" in strategy do %>
  @doc "Logs the User in using the id_token strategy.\n" <> @extra_login_doc
  def log_in_user_with_id_token(conn, %Supabase.Client{} = client, params \\ %{}) do
    client
    |> Auth.sign_in_with_id_token(params)
    |> login_with_session(conn, client, params)
  end
<% end %>

<%= if "oauth" in strategy do %>
  @doc """
  Starts an OAuth flow and redirects externally to the generated authorization URL.

  Returns `{:ok, conn}` without creating a session. Auth errors are returned unchanged.
  """
  def log_in_user_with_oauth(conn, %Supabase.Client{} = client, params \\ %{}) do
    client
    |> Auth.sign_in_with_oauth(params)
    |> redirect_oauth(conn)
  end
<% end %>

<%= if "anon" in strategy do %>
  @doc "Logs the User in using the anon strategy.\n" <> @extra_login_doc
  def log_in_user_anonymously(conn, %Supabase.Client{} = client, params \\ %{}) do
    client
    |> Auth.sign_in_anonymously(params)
    |> login_with_session(conn, client, params)
  end
<% end %>

  defp do_login(conn, client, %Session{} = session, params) do
    user_return_to = get_session(conn, :user_return_to)

    conn =
      conn
      |> renew_session()
      |> put_token_in_session(client, session)
      |> maybe_write_remember_me_cookie(session, params)
      |> fetch_current_user(client: client)
      |> redirect(to: user_return_to || signed_in_path())

    {:ok, conn}
  end

  defp login_with_session({:ok, %Session{} = session}, conn, client, params) do
    do_login(conn, client, session, params)
  end

  defp login_with_session({:error, _} = error, _conn, _client, _params), do: error

  defp redirect_oauth({:ok, %{url: url}}, conn) when is_binary(url) do
    {:ok, redirect(conn, external: url)}
  end

  defp redirect_oauth({:error, _} = error, _conn), do: error

  defp redirect_sso({:ok, url}, conn) when is_binary(url) do
    {:ok, redirect(conn, external: url)}
  end

  defp redirect_sso({:error, _} = error, _conn), do: error

  defp return_otp_result(:ok, conn), do: {:ok, conn}

  defp return_otp_result({:ok, message_id}, conn) when is_binary(message_id), do: {:ok, conn}

  defp return_otp_result({:error, _} = error, _conn), do: error

  defp maybe_write_remember_me_cookie(conn, session, %{"remember_me" => "true"}) do
    put_resp_cookie(conn, @remember_me_cookie, session.access_token, @remember_me_options)
  end

  defp maybe_write_remember_me_cookie(conn, _session, _params) do
    conn
  end

  # This function renews the session ID and erases the whole
  # session to avoid fixation attacks. If there is any data
  # in the session you may want to preserve after log in/log out,
  # you must explicitly fetch the session data before clearing
  # and then immediately set it after clearing, for example:
  #
  #     defp renew_session(conn) do
  #       preferred_locale = get_session(conn, :preferred_locale)
  #
  #       conn
  #       |> configure_session(renew: true)
  #       |> clear_session()
  #       |> put_session(:preferred_locale, preferred_locale)
  #     end
  #
  defp renew_session(conn) do
    conn
    |> configure_session(renew: true)
    |> clear_session()
  end

  @doc """
  Logs the user out.

  It clears all session data for safety. See renew_session.
  """
  def log_out_user(conn, %Supabase.Client{} = client, scope) do
    user_token = get_session(conn, :user_token)
    session = %Session{access_token: user_token}
    user_token && Admin.sign_out(client, session, scope)

    live_socket_id = get_session(conn, :live_socket_id)

    if live_socket_id do
      <%= inspect(endpoint_module) %>.broadcast(live_socket_id, "disconnect", %{})
    end

    conn
    |> renew_session()
    |> delete_resp_cookie(@remember_me_cookie)
    |> redirect(to: ~p"/")
  end

  @doc "Authenticates the #{User} by looking into the session and remember me token."
  def fetch_current_user(conn, opts) do
    client = Keyword.fetch!(opts, :client)
    {user_token, conn} = ensure_user_token(client, conn)
    user = user_token && fetch_user_from_session_token(client, user_token)
    assign(conn, :current_user, user)
  end

  defp fetch_user_from_session_token(client, user_token) do
    case Auth.get_user(client, %Session{access_token: user_token}) do
      {:ok, %User{} = user} -> user
      _ -> nil
    end
  end

  defp ensure_user_token(client, conn) do
    if token = get_session(conn, :user_token) do
      {token, conn}
    else
      conn = fetch_cookies(conn, signed: [@remember_me_cookie])

      if token = conn.cookies[@remember_me_cookie] do
        session = %Session{access_token: token, refresh_token: nil}
        {token, put_token_in_session(conn, client, session)}
      else
        {nil, conn}
      end
    end
  end

<%= if live? do %>
  @doc """
  Handles mounting and authenticating the current_user in LiveViews.

  ## `on_mount` arguments

    * `:mount_current_user` - Assigns current_user
      to socket assigns based on user_token, or nil if
      there's no user_token or no matching user.

    * `:ensure_authenticated` - Authenticates the user from the session,
      and assigns the current_user to socket assigns based
      on user_token.
      Redirects to login page if there's no logged user.

    * `:redirect_if_user_is_authenticated` - Authenticates the user from the session.
      Redirects to signed_in_path if there's a logged user.

  ## Examples

  Use the `on_mount` lifecycle macro in LiveViews to mount or authenticate
  the current_user:

      defmodule <%= inspect web_module %>.PageLive do
        use <%= inspect web_module %>, :live_view

        on_mount {<%= inspect auth_module %>, :mount_current_user}
        ...
      end

  Or use the `live_session` of your router to invoke the on_mount callback:

      live_session :authenticated, on_mount: [{<%= inspect auth_module %>, :ensure_authenticated}] do
        live "/profile", ProfileLive, :index
      end
  """
  def on_mount(:mount_current_user, _params, session, socket) do
    client = socket.assigns[:supabase_client] ||
      raise "Supabase client not found in socket assigns. Call assign_supabase_client/2 in your LiveView mount/3."

    {:cont, mount_current_user(socket, session, client)}
  end

  def on_mount(:ensure_authenticated, _params, session, socket) do
    client = socket.assigns[:supabase_client] ||
      raise "Supabase client not found in socket assigns. Call assign_supabase_client/2 in your LiveView mount/3."

    socket = mount_current_user(socket, session, client)

    if socket.assigns.current_user do
      {:cont, socket}
    else
      socket =
        socket
        |> Phoenix.LiveView.put_flash(:error, "You must log in to access this page.")
        |> Phoenix.LiveView.redirect(to: ~p"/login")

      {:halt, socket}
    end
  end

  def on_mount(:redirect_if_user_is_authenticated, _params, session, socket) do
    client = socket.assigns[:supabase_client] ||
      raise "Supabase client not found in socket assigns. Call assign_supabase_client/2 in your LiveView mount/3."

    socket = mount_current_user(socket, session, client)

    if socket.assigns.current_user do
      {:halt, Phoenix.LiveView.redirect(socket, to: signed_in_path())}
    else
      {:cont, socket}
    end
  end

  def mount_current_user(socket, session, client) do
    Phoenix.Component.assign_new(socket, :current_user, fn ->
      if user_token = session["user_token"] do
        maybe_get_current_user(client, %Session{access_token: user_token})
      end
    end)
  end

  defp maybe_get_current_user(client, session) do
    case Auth.get_user(client, session) do
      {:ok, %User{} = user} -> user
      _ -> nil
    end
  end
<% end %>

  @doc """
  Used for routes that require the user to not be authenticated.
  """
  def redirect_if_user_is_authenticated(conn, _opts) do
    if conn.assigns[:current_user] do
      conn
      |> redirect(to: signed_in_path())
      |> halt()
    else
      conn
    end
  end

  @doc """
  Used for routes that require the user to be authenticated.
  """
  def require_authenticated_user(conn, _opts) do
    if conn.assigns[:current_user] do
      conn
    else
      conn
      |> put_flash(:error, "You must log in to access this page.")
      |> maybe_store_return_to()
      |> redirect(to: ~p"/login")
      |> halt()
    end
  end

  defp put_token_in_session(conn, _client, %Session{} = session) do
    conn
    |> put_session(:user_token, session.access_token)
    |> put_session(:refresh_token, session.refresh_token)
    |> put_session(:live_socket_id, "users_sessions:#{session.access_token}")
  end

  defp maybe_store_return_to(%{method: "GET"} = conn) do
    put_session(conn, :user_return_to, current_path(conn))
  end

  defp maybe_store_return_to(conn), do: conn

  defp signed_in_path, do: ~p"/"
end
