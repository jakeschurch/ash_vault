module
import Elixir.Window
open Lynx Elixir.Window

theorem exact_window (now token earliest : Int) :
    «valid?/3» (.integer now) (.integer token) (.integer earliest) =
      .ok (if now < token ∧ now < earliest then Term.true else Term.false) := by
  by_cases t : now < token <;> by_cases e : now < earliest <;>
    simp [«valid?/3», t, e]

#print axioms exact_window

theorem token_equality_expires :
    «valid?/3» (.integer 1) (.integer 1) (.integer 2) = .ok Term.false := by rfl
