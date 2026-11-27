defmodule Supabase.Auth.PlugTest do
  use ExUnit.Case, async: true

  import Mox
  import Plug.Conn
  import Supabase.Auth.SessionFixture
  import Supabase.Auth.UserFixture

  alias Supabase.Auth.PlugTest.UserAuth
  alias Supabase.Fetcher.Request

  setup :verify_on_exit!

  setup do
    {:ok, client: Supabase.init_client!("https://localhost:54321", "test-api-key")}
  end

  defmodule Endpoint do
    @moduledoc false

    def broadcast(_topic, _event, _payload), do: :ok
  end

  defmodule UserAuth do
    @moduledoc false
    use Supabase.Auth.Plug,
      endpoint: Supabase.Auth.PlugTest.Endpoint,
      signed_in_path: "/dashboard",
      not_authenticated_path: "/login"
  end

  describe "log_in_with_password/3" do
    test "stores the returned session and redirects", %{client: client} do
      expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
        assert request.method == :post
        assert request.url.path =~ "/token"

        session = session_fixture_json(access_token: "access-token", refresh_token: "refresh-token")
        {:ok, %Finch.Response{status: 201, body: session, headers: []}}
      end)

      conn = test_conn()

      assert {:ok, conn} =
               UserAuth.log_in_with_password(conn, client, %{
                 "remember_me" => "true",
                 "email" => "user@example.com",
                 "password" => "secret"
               })

      assert get_session(conn, :user_token) == "access-token"
      assert get_session(conn, :refresh_token) == "refresh-token"
      assert conn.status == 302
      assert Phoenix.ConnTest.redirected_to(conn) == "/dashboard"
      assert get_resp_header(conn, "set-cookie") != []
    end
  end

  describe "update_user/3" do
    test "updates the current user using a PUT request with PKCE fields" do
      client =
        Supabase.init_client!("https://localhost:54321", "test-api-key", auth: [flow_type: :pkce])

      expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
        assert request.method == :put
        assert request.url.path =~ "/user"
        assert Request.get_header(request, "authorization") == "Bearer access-token"
        assert Request.get_query_param(request, "redirect_to") == "https://app.example/email-change"

        assert %{
                 "code_challenge" => challenge,
                 "code_challenge_method" => "s256",
                 "email" => "updated@example.com",
                 "email_redirect_to" => "https://app.example/email-change"
               } = Supabase.json_library().decode!(request.body)

        assert is_binary(challenge)
        refute challenge == ""

        {:ok,
         %Finch.Response{
           status: 200,
           body: user_fixture_json(email: "updated@example.com"),
           headers: []
         }}
      end)

      conn =
        test_conn()
        |> assign(:current_user, user_fixture())
        |> put_session(:user_token, "access-token")

      assert {:ok, returned_conn} =
               UserAuth.update_user(conn, client, %{
                 email: "updated@example.com",
                 email_redirect_to: "https://app.example/email-change"
               })

      assert %Supabase.Auth.User{email: "updated@example.com"} =
               returned_conn.assigns.current_user

      assert get_session(returned_conn, :user_token) == "access-token"
    end

    test "returns update errors unchanged", %{client: client} do
      expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
        assert request.method == :put
        assert request.url.path =~ "/user"
        assert Request.get_header(request, "authorization") == "Bearer access-token"

        {:ok, %Finch.Response{status: 401, body: ~s({"message":"invalid token"}), headers: []}}
      end)

      conn =
        test_conn()
        |> assign(:current_user, user_fixture())
        |> put_session(:user_token, "access-token")

      assert {:error, %Supabase.Error{}} =
               UserAuth.update_user(conn, client, %{email: "updated@example.com"})
    end
  end

  describe "log_in_with_oauth/3" do
    test "redirects externally without authenticating", %{client: client} do
      params = %{provider: :github, options: %{redirect_to: "https://app.example/callback"}}
      {:ok, %{url: url}} = Supabase.Auth.sign_in_with_oauth(client, params)

      conn = test_conn()

      assert {:ok, conn} = UserAuth.log_in_with_oauth(conn, client, params)

      assert conn.status == 302
      assert get_resp_header(conn, "location") == [url]
      assert get_session(conn, :user_token) == nil
      assert get_session(conn, :refresh_token) == nil
    end
  end

  describe "log_in_with_sso/3" do
    test "redirects externally without authenticating", %{client: client} do
      url = "https://identity.example/sso"

      expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
        assert request.method == :post
        assert request.url.path =~ "/sso"

        body = ~s({"url":"#{url}"})
        {:ok, %Finch.Response{status: 201, body: body, headers: []}}
      end)

      conn = test_conn()

      assert {:ok, conn} =
               UserAuth.log_in_with_sso(conn, client, %{provider_id: "provider-123"})

      assert conn.status == 302
      assert get_resp_header(conn, "location") == [url]
      assert get_session(conn, :user_token) == nil
      assert get_session(conn, :refresh_token) == nil
    end
  end

  describe "log_in_with_otp/3" do
    test "returns the incoming connection after sending an email OTP", %{client: client} do
      expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
        assert request.method == :post
        assert request.url.path =~ "/otp"
        {:ok, %Finch.Response{status: 200, body: "{}", headers: []}}
      end)

      conn = test_conn()

      assert {:ok, returned_conn} =
               UserAuth.log_in_with_otp(conn, client, %{email: "user@example.com"})

      assert returned_conn == conn
      assert get_session(returned_conn, :user_token) == nil
      assert get_session(returned_conn, :refresh_token) == nil
      assert returned_conn.status == nil
    end

    test "returns the incoming connection after sending an SMS OTP", %{client: client} do
      expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
        assert request.method == :post
        assert request.url.path =~ "/otp"
        body = ~s({"message_id":"message-123"})
        {:ok, %Finch.Response{status: 200, body: body, headers: []}}
      end)

      conn = test_conn()

      assert {:ok, returned_conn} =
               UserAuth.log_in_with_otp(conn, client, %{phone: "+15555550123"})

      assert returned_conn == conn
      assert get_session(returned_conn, :user_token) == nil
      assert get_session(returned_conn, :refresh_token) == nil
      assert returned_conn.status == nil
    end
  end

  describe "verify_otp_and_log_in/3" do
    test "logs in with the verified session", %{client: client} do
      expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
        assert request.method == :post
        assert request.url.path =~ "/verify"

        user = [id: "user-123"] |> user_fixture() |> Map.from_struct()
        body = session_fixture_json(access_token: "verified-token", user: user)
        {:ok, %Finch.Response{status: 201, body: body, headers: []}}
      end)

      assert {:ok, conn} =
               UserAuth.verify_otp_and_log_in(test_conn(), client, %{
                 email: "user@example.com",
                 token: "123456",
                 type: :email
               })

      assert get_session(conn, :user_token) == "verified-token"
      assert conn.status == 302
      assert Phoenix.ConnTest.redirected_to(conn) == "/dashboard"
    end
  end

  describe "Auth errors" do
    test "returns a password sign-in error unchanged", %{client: client} do
      expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
        assert request.method == :post
        assert request.url.path =~ "/token"
        {:ok, %Finch.Response{status: 401, body: "{}", headers: []}}
      end)

      assert {:error, %Supabase.Error{}} =
               UserAuth.log_in_with_password(test_conn(), client, %{
                 email: "user@example.com",
                 password: "incorrect"
               })
    end
  end

  defp test_conn do
    conn = Map.put(Phoenix.ConnTest.build_conn(), :secret_key_base, String.duplicate("a", 64))

    Plug.Test.init_test_session(conn, %{})
  end
end
