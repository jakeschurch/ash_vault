Mix.install([{:lynx, path: Path.expand("lynx")}])

defmodule ExpiryProjection do
  @moduledoc """
  Model a verified record with a finite token expiry and at least one
  deadline. Use integer instants and the earliest record deadline. The
  integration tests exercise the clock, record load and Ash hook order.
  """

  def predicate(tree) do
    [comparison] = for {:defp, _, [{:live?, _, [{:=, _, _}, _]}, [do: expr]]} <- tree, do: expr

    [token] =
      for {:defp, _, [{:live_token?, _, [{:expiry, _, _} | _]}, [do: expr]]} <- tree, do: expr

    "live?(expiry, now)" = Macro.to_string(token)

    [read] = for {:defp, _, [{:verify_read, _, _}, [do: body]]} <- tree, do: body

    [guards] =
      for {:with, _, [{:<-, _, [_, {:records, _, _}]} | clauses]} <- Macro.prewalker(read),
          do: clauses

    for {:<-, _, [true, check]} <- guards, reduce: true do
      predicate ->
        instant =
          case Macro.to_string(check) do
            "live_token?(verified.expires_at, definition, deadlines, now)" -> :token
            "Enum.all?(deadlines, &live?(Map.get(record, &1), now))" -> :earliest
          end

        test = compare(comparison, Macro.var(instant, nil))
        quote do: unquote(predicate) and unquote(test)
    end
  end

  # DateTime.before? is strict chronological order, including microseconds.
  defp compare(
         {{:., _, [{:__aliases__, _, [:DateTime]}, :before?]}, _, [{:now, _, _}, {:at, _, _}]},
         at
       ),
       do: quote(do: var!(now) < unquote(at))
end

path = Path.expand("../lib/ash_vault/macaroon/preparations/verify.ex", __DIR__)
source = File.read!(path)
[mode] = System.argv()

candidate =
  case mode do
    "original" ->
      source

    "weakened" ->
      [prefix, suffix] =
        String.split(
          source,
          "true <- live_token?(verified.expires_at, definition, deadlines, now),"
        )

      prefix <> suffix
  end

guard = candidate |> Code.string_to_quoted!() |> Macro.prewalker() |> ExpiryProjection.predicate()

Code.compile_quoted(
  quote do
    defmodule Window do
      use Lynx.Recorder
      def valid?(var!(now), var!(token), var!(earliest)), do: unquote(guard)
    end
  end
)

reports =
  Lynx.translate([{Window, :valid?, 3}], "expiry_output",
    postlude: Path.join(__DIR__, "laws"),
    cache: false
  )

[proof] = Enum.filter(reports, &(&1.module == "Expiry"))
errors = for report <- reports, d <- report.diagnostics, d.severity == :error, do: d.message
Enum.each(proof.diagnostics, &IO.puts(&1.message))

case mode do
  "original" ->
    [] = errors
    true = Enum.all?(reports, &(&1.status == :ok))

    [axioms] =
      for d <- proof.diagnostics, d.message =~ ".exact_window' depends on axioms:", do: d.message

    false = axioms =~ "sorryAx"

  "weakened" ->
    2 = length(errors)
    true = Enum.any?(errors, &String.starts_with?(&1, "unsolved goals"))
    witness = "«valid?/3» (Term.integer 1) (Term.integer 1) (Term.integer 2)"
    true = Enum.any?(errors, &(&1 =~ "Tactic `rfl` failed" and &1 =~ witness))
    IO.puts("PASS rejected a read that ignored token expiry")
end
