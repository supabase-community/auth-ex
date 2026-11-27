defmodule Supabase.Auth.AuthTemplateTest do
  use ExUnit.Case, async: true

  import Mox
  import Phoenix.ConnTest
  import Plug.Conn
  import Supabase.Auth.SessionFixture
  import Supabase.Auth.UserFixture

  alias Supabase.Auth.AuthTemplateTest.GeneratedAuth
  alias Supabase.Fetcher.Request

  setup :verify_on_exit!

  setup do
    {:ok, client: Supabase.init_client!("https://localhost:54321", "test-api-key")}
  end

  defmodule TestWeb do
    @moduledoc false

    defmacro __using__(:verified_routes) do
      quote do
        import Supabase.Auth.AuthTemplateTest.TestWeb, only: [sigil_p: 2]
      end
    end

    defmacro sigil_p({:<<>>, _meta, [path]}, _modifiers), do: path
  end

  defmodule Endpoint do
    @moduledoc false

    def broadcast(_topic, _event, _payload), do: :ok
  end

  template_path = Path.expand("../../priv/templates/supabase.gen.auth/auth.ex", __DIR__)
  auth_module = Module.concat(__MODULE__, "GeneratedAuth")

  source =
    EEx.eval_file(template_path,
      auth_module: auth_module,
      web_module: Supabase.Auth.AuthTemplateTest.TestWeb,
      strategy: ["password", "otp", "sso", "id_token", "oauth", "anon"],
      live?: false,
      web_app_name: :test_app_web,
      endpoint_module: Supabase.Auth.AuthTemplateTest.Endpoint
    )

  _compiled_modules = Code.compile_string(source, template_path)

  test "generated password login returns the authenticated connection", %{client: client} do
    expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
      assert request.url.path =~ "/token"
      body = session_fixture_json(access_token: "template-access", refresh_token: "template-refresh")
      {:ok, %Finch.Response{status: 201, body: body, headers: []}}
    end)

    expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
      assert request.url.path =~ "/user"
      body = user_fixture_json(id: "template-user")
      {:ok, %Finch.Response{status: 200, body: body, headers: []}}
    end)

    assert {:ok, conn} =
             apply(GeneratedAuth, :log_in_user_with_password, [
               test_conn(),
               client,
               %{
                 email: "user@example.com",
                 password: "secret"
               }
             ])

    assert get_session(conn, :user_token) == "template-access"
    assert get_session(conn, :refresh_token) == "template-refresh"
    assert conn.status == 302
  end

  test "generated OAuth login externally redirects without authenticating", %{client: client} do
    params = %{provider: :github}
    {:ok, %{url: url}} = Supabase.Auth.sign_in_with_oauth(client, params)

    assert {:ok, conn} =
             apply(GeneratedAuth, :log_in_user_with_oauth, [
               test_conn(),
               client,
               params
             ])

    assert get_resp_header(conn, "location") == [url]
    assert get_session(conn, :user_token) == nil
    assert get_session(conn, :refresh_token) == nil
  end

  test "generated SSO login externally redirects without authenticating", %{client: client} do
    url = "https://identity.example/sso"

    expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
      assert request.url.path =~ "/sso"
      {:ok, %Finch.Response{status: 201, body: ~s({"data":{"url":"#{url}"}}), headers: []}}
    end)

    assert {:ok, conn} =
             apply(GeneratedAuth, :log_in_user_with_sso, [
               test_conn(),
               client,
               %{provider_id: "provider-123"}
             ])

    assert get_resp_header(conn, "location") == [url]
    assert get_session(conn, :user_token) == nil
    assert get_session(conn, :refresh_token) == nil
  end

  test "generated OTP request returns the unchanged connection", %{client: client} do
    expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
      assert request.url.path =~ "/otp"
      {:ok, %Finch.Response{status: 200, body: "{}", headers: []}}
    end)

    conn = test_conn()

    assert {:ok, ^conn} =
             apply(GeneratedAuth, :log_in_user_with_otp, [
               conn,
               client,
               %{email: "user@example.com"}
             ])
  end

  test "generated OTP SMS request returns the unchanged connection", %{client: client} do
    expect(TestHTTPClient, :request, fn %Request{} = request, _opts ->
      assert request.url.path =~ "/otp"
      {:ok, %Finch.Response{status: 200, body: ~s({"data":{"message_id":"message-123"}}), headers: []}}
    end)

    conn = test_conn()

    assert {:ok, ^conn} =
             apply(GeneratedAuth, :log_in_user_with_otp, [
               conn,
               client,
               %{phone: "+15555550123"}
             ])
  end

  defp test_conn do
    conn = Map.put(build_conn(), :secret_key_base, String.duplicate("a", 64))

    Plug.Test.init_test_session(conn, %{})
  end
end
