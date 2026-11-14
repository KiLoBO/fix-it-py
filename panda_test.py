import pandas as pd


def main():
    df = pd.read_excel("acas_dummy.xlsx")
    df = df.rename(
        columns={
            "Plugin": "plugin_id",
            "Plugin Name": "plugin_name",
            "Severity": "severity",
            "IP Address": "ip",
            "NetBIOS Name": "netbios",
        }
    )
    df["netbios"] = df["netbios"].fillna("")
    df["hostname"] = df["netbios"].str.split("\\").str[-1]

    # for row in df.itertuples(index=False):

    # for row in df.itertuples(index=False):
    #     print(row.plugin_id, row.ip, row.hostname or "(no NetBIOS)")


if __name__ == "__main__":
    main()
