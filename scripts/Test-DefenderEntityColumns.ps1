function Test-DefenderEntityColumns {
    param(
        [Parameter(Mandatory)] $Entities,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $Schema,
        [Parameter(Mandatory)] [string] $RuleId
    )

    foreach ($entity in $Entities.PSObject.Properties) {
        foreach ($mapping in $entity.Value) {
            foreach ($field in $mapping.PSObject.Properties) {
                $column = @($Schema | Where-Object { $_.Name -ceq $field.Value })
                if ($column.Count -ne 1) {
                    throw "Rule '$RuleId' maps $($entity.Name).$($field.Name) to missing or ambiguous output column '$($field.Value)'."
                }
                if ($column[0].Type -notin @('String', 'string')) {
                    throw "Rule '$RuleId' maps $($entity.Name).$($field.Name) to non-string output column '$($field.Value)' ($($column[0].Type))."
                }
            }
        }
    }
}
