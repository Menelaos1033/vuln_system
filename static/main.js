//加载漏洞表格
fetch('/api/vulns')
  .then(res => res.json())
  .then(data => {
    const tbody = document.querySelector('#vulnTable tbody');
    tbody.innerHTML = '';
    data.forEach(v => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${v.vuln_name}</td>
        <td>${v.severity}</td>
        <td>${v.count}</td>
      `;
      tbody.appendChild(tr);
    });
  });

//绘制漏洞等级统计图
fetch('/api/statistics')
  .then(res => res.json())
  .then(data => {
    new Chart(document.getElementById('severityChart'), {
      type: 'bar',
      data: {
        labels: Object.keys(data),
        datasets: [{
          label: '漏洞数量',
          data: Object.values(data)
        }]
      }
    });
  });

