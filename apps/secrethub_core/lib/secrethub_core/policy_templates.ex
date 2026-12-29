defmodule SecretHub.Core.PolicyTemplates do
  @moduledoc """
  Runtime policy drafts. A draft has no scope until the operator makes an
  explicit selection. Saved UTC dates are fixed and never slide on later reads.
  """

  alias SecretHub.Core.PolicyEvaluator

  @weekdays ~w(monday tuesday wednesday thursday friday)
  @custom [:allowed_secrets, :allowed_operations]
  @hours %{"time_of_day" => "09:00-17:00", "days_of_week" => @weekdays}

  @doc "Returns the supported runtime templates."
  def list_templates do
    today = Date.utc_today()

    [
      template(
        "business_hours",
        "Business Hours Access",
        "Read secrets on weekdays from 09:00 to 17:00 UTC.",
        "time_based",
        paths: ["*"],
        conditions: @hours,
        fields: @custom ++ [:time_of_day, :days_of_week]
      ),
      template(
        "application_config",
        "Application Configuration",
        "Read configuration entries under app.config. Adjust the prefix to match the application.",
        "permissions",
        paths: ["app.config.*"]
      ),
      template(
        "read_only",
        "Read-Only Access",
        "Read single-segment paths. Replace the wildcard with the required paths before use.",
        "permissions",
        paths: ["*"]
      ),
      template(
        "emergency_read",
        "Emergency Read",
        "Read recovery entries for the current UTC date. Review the resource list and the final date before saving.",
        "emergency",
        paths: ["recovery.*"],
        conditions: %{"date_range" => date_range(today, 0)},
        fields: [:allowed_secrets, :date_range]
      ),
      template(
        "dev_environment",
        "Development Environment",
        "Read development and staging secrets. Publication requires an explicit secret_write grant.",
        "environment",
        paths: ["dev.*", "staging.*"],
        fields: @custom
      ),
      template(
        "production_weekdays",
        "Production Weekday Read",
        "Read production secrets on weekdays from 09:00 to 17:00 UTC.",
        "production",
        paths: ["prod.*"],
        conditions: @hours,
        fields: [:allowed_secrets, :time_of_day, :days_of_week]
      ),
      template(
        "time_limited",
        "Time-Limited Access",
        "Read access for seven UTC calendar dates, including today. Adjust the dates before saving.",
        "time_based",
        paths: ["*"],
        conditions: %{"date_range" => date_range(today, 6)},
        fields: @custom ++ [:date_range]
      ),
      template(
        "regional_config",
        "Regional Configuration",
        "Read two regional configuration prefixes. Set the resource paths for each region.",
        "environment",
        paths: ["region.east.*", "region.west.*"]
      )
    ]
  end

  defp template(name, display, description, category, opts) do
    %{
      name: name,
      display_name: display,
      description: description,
      category: category,
      policy_document: %{
        "version" => "1.0",
        "allowed_secrets" => Keyword.fetch!(opts, :paths),
        "allowed_operations" => ["read"],
        "conditions" => Keyword.get(opts, :conditions, %{})
      },
      example_usage:
        "Select the intended runtime subjects and review each path. A single * matches one segment.",
      customizable_fields: Keyword.get(opts, :fields, [:allowed_secrets])
    }
  end

  defp date_range(first, days), do: "#{first},#{Date.add(first, days)}"

  def get_template(name), do: Enum.find(list_templates(), &(&1.name == name))

  @doc "Builds attributes for Policies.create_runtime_policy/2. Does not persist the draft."
  def create_from_template(name, params) do
    with {:ok, template, document} <- prepare(name, params) do
      {:ok,
       %{
         "name" => Map.get(params, :name, name),
         "description" => Map.get(params, :description, template.description),
         "entity_bindings" => Map.get(params, :entity_bindings, []),
         "policy_document" => document
       }}
    end
  end

  def validate_template_params(name, params) do
    with {:ok, _, _} <- prepare(name, params), do: {:ok, params}
  end

  defp prepare(name, params) do
    with %{} = template <- get_template(name),
         [] <-
           Map.keys(params) --
             (template.customizable_fields ++ [:name, :description, :entity_bindings]) do
      document = merge_params(template.policy_document, params)

      case PolicyEvaluator.runtime_errors(document) do
        [] -> {:ok, template, document}
        errors -> {:error, Enum.join(errors, ", ")}
      end
    else
      nil -> {:error, "Template not found"}
      _ -> {:error, "Invalid fields for template"}
    end
  end

  defp merge_params(document, params) do
    Enum.reduce(params, document, fn
      {key, value}, doc when key in @custom ->
        Map.put(doc, Atom.to_string(key), value)

      {key, value}, doc when key in [:time_of_day, :days_of_week, :date_range] ->
        put_in(doc, ["conditions", Atom.to_string(key)], value)

      _, doc ->
        doc
    end)
  end

  def get_categories do
    [
      %{id: "time_based", name: "Time-Based Access", description: "UTC windows and date limits"},
      %{
        id: "permissions",
        name: "Permission Levels",
        description: "Read grants for selected paths"
      },
      %{id: "environment", name: "Environment-Specific", description: "Scoped resource paths"},
      %{id: "emergency", name: "Emergency Access", description: "Temporary recovery access"},
      %{id: "production", name: "Production", description: "Restricted production reads"}
    ]
  end

  def get_templates_by_category(category_id) do
    Enum.filter(list_templates(), &(&1.category == category_id))
  end
end
