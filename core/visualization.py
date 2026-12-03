"""Plotly views; no Streamlit dependency."""
import plotly.graph_objects as go

def process_chart(forest):
    nodes=[]; edges=[]; stack=[(n,0,None) for n in reversed(forest['roots'])]; levels={}
    while stack:
        n,depth,parent=stack.pop(); x=levels.get(depth,0); levels[depth]=x+1
        idx=len(nodes); nodes.append((x,-depth,n))
        if parent is not None: edges.append((parent,idx))
        stack.extend((c,depth+1,idx) for c in reversed(n['children']))
    # Center each depth independently, retaining parent relationships in edges.
    nodes=[(x-(levels[-y]-1)/2,y,n) for x,y,n in nodes]
    ex=[];ey=[]
    for a,b in edges:
        ex.extend([nodes[a][0],nodes[b][0],None]);ey.extend([nodes[a][1],nodes[b][1],None])
    fig=go.Figure(go.Scatter(x=ex,y=ey,mode='lines',line=dict(color='#64748b',width=2),hoverinfo='skip'))
    fig.add_trace(go.Scatter(x=[x for x,y,n in nodes],y=[y for x,y,n in nodes],mode='markers+text',marker=dict(size=17,color='#38bdf8'),text=[n['process'] or 'Unknown process' for x,y,n in nodes],textposition='top center',customdata=[[n['instance'],n['pid'],n['event_id']] for x,y,n in nodes],hovertemplate='%{text}<br>Instance: %{customdata[0]}<br>PID: %{customdata[1]}<br>Evidence: %{customdata[2]}<extra></extra>'))
    fig.update_layout(showlegend=False,height=max(300,100*len(levels)+70),margin=dict(l=20,r=20,t=35,b=25),xaxis=dict(visible=False),yaxis=dict(visible=False,range=[-max(len(levels)-1,0)-0.5,0.7]),hovermode='closest')
    return fig
